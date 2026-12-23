// SPDX-License-Identifier: Apache-2.0

//! Sub-millisecond BM25 + field + CSR link-graph querying over [`InvertedIndex`], delegating all
//! selection rendering, redaction, excerpting, and fence widening to [`crate::context`].

use std::{collections::HashSet, path::Path};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::{
    Budget, Config, Ranked, Selection,
    context::{self, RankedItem},
    rank::{
        self, B, CONTENT_EVIDENCE, DEFINITION_MATCH, EXACT_DEFINITION, FIELD_EVIDENCE, FOCUS_BOOST,
        K1, MAX_TERMS, NAMED, NAMED_BY_FILE_NAME, PATH_MATCH, Query, Reason, Scratch, hits,
        in_focus, is_doc_path, is_noisy_test_def_name, mentions,
    },
};

use super::{
    BaseIndex, CandidateAccum, DeltaEntry, InvertedIndex, MAX_OWNERS, QueryScratch, ScannedKind,
    ScoredDoc, fnv1a_64, is_mention_word_char, read_varint,
};

impl InvertedIndex {
    /// Scores `question` (with optional `focus` and `config` path exclusions) in sub-millisecond
    /// time using the inverted index and CSR link graph.
    ///
    /// Returns `(query, scored_docs, total_visible_files)` where `scored_docs` contains top
    /// positive-score documents (up to `top_k` when `Some`) sorted by `(score desc, path asc)`.
    /// When `reasons_target` is `Some((want, skip_oversized))`, stops reconstructing `Reason`
    /// strings as soon as `want` matching reasons have been
    /// produced.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query_ranked(
        &self,
        question: &str,
        extensions: &HashSet<String>,
        focus: &[String],
        config: &Config,
        top_k: Option<usize>,
        reasons_target: Option<(usize, bool)>,
        scratch: &mut QueryScratch,
    ) -> (Query, Vec<ScoredDoc>, usize) {
        let query = Query::new(question, extensions);
        let base = &self.base;
        let has_config_filters = config.has_path_filters();

        // Determine live mask over base docs.
        let base_n = base.doc_count;
        let has_dead = !self.dead_base.is_empty() || has_config_filters;
        let live_mask: Option<Vec<bool>> = if has_dead {
            let mut mask = vec![true; base_n];
            for &dead in &self.dead_base {
                if (dead as usize) < base_n {
                    mask[dead as usize] = false;
                }
            }
            if has_config_filters {
                for (i, slot) in mask.iter_mut().enumerate() {
                    if *slot && config.ignores_path(base.path(i as u32)) {
                        *slot = false;
                    }
                }
            }
            Some(mask)
        } else {
            None
        };

        // Visible delta entries (excluding Binary and config-ignored paths), sorted by path.
        let mut live_delta: Vec<&DeltaEntry> = self
            .delta
            .values()
            .filter(|e| {
                !matches!(e.kind, ScannedKind::Binary)
                    && (!has_config_filters || !config.ignores_path(&e.path))
            })
            .collect();
        live_delta.sort_unstable_by(|a, b| a.path.cmp(&b.path));

        // Exact global totals (visible doc count, text doc count, total token length).
        let (mut visible_count, mut text_docs, mut total_len) = match &live_mask {
            None => (base_n, base.text_doc_count, base.total_token_len),
            Some(mask) => {
                let mut vc = 0usize;
                let mut td = 0usize;
                let mut tl = 0u64;
                for (i, &alive) in mask.iter().enumerate() {
                    if alive {
                        vc += 1;
                        let len = base.lengths[i];
                        if len != u32::MAX {
                            td += 1;
                            tl += u64::from(len);
                        }
                    }
                }
                (vc, td, tl)
            }
        };
        for entry in &live_delta {
            visible_count += 1;
            if let ScannedKind::Text { scan, .. } = &entry.kind {
                text_docs += 1;
                total_len += u64::from(scan.length);
            }
        }
        if visible_count == 0 {
            return (query, Vec::new(), 0);
        }

        let epoch = scratch.begin(base_n);
        let terms_len = query.terms.len();
        let mut df = [0u32; MAX_TERMS];
        let mut path_count = [0usize; MAX_TERMS];
        let mut def_count = [0usize; MAX_TERMS];

        // --- 1. Named files in base (O(query_len), zero full scan) ---
        find_named_base_docs(base, &query, live_mask.as_deref(), epoch, scratch);

        // --- 2. Focus files in base ---
        if !focus.is_empty() {
            for doc_id in 0..base_n {
                if live_mask.as_ref().is_some_and(|m| !m[doc_id]) {
                    continue;
                }
                if in_focus(base.path(doc_id as u32), focus) {
                    let _ = scratch.candidate_mut(epoch, doc_id as u32);
                }
            }
        }

        // --- 3. Field inverted index lookup (path + definition, exact + prefix) ---
        for (term_idx, term) in query.terms.iter().enumerate() {
            let tbytes = term.as_bytes();
            let bit = 1u32 << term_idx;
            let first = usize::from(tbytes[0]);
            let bucket_lo = base.field_first_byte[first] as usize;
            let bucket_hi = base.field_first_byte[first + 1] as usize;
            if bucket_lo == bucket_hi {
                continue;
            }
            let rel = partition_field_keys(base, bucket_lo, bucket_hi, tbytes);
            let mut key_idx = bucket_lo + rel;
            let allow_prefix = tbytes.len() >= 4;
            while key_idx < bucket_hi {
                let key = base.field_key(key_idx);
                let is_exact_key = key == tbytes;
                if !is_exact_key && (!allow_prefix || !key.starts_with(tbytes)) {
                    break;
                }
                // Path postings.
                let ps = base.field_path_starts[key_idx] as usize;
                let pe = base.field_path_starts[key_idx + 1] as usize;
                if ps < pe {
                    let slice = &base.field_path_postings[ps..pe];
                    let mut at = 0usize;
                    let mut doc_id = 0u32;
                    let mut first_p = true;
                    while at < slice.len() {
                        let Some(delta) = read_varint(slice, &mut at) else {
                            break;
                        };
                        doc_id = if first_p {
                            first_p = false;
                            delta
                        } else {
                            let Some(next) = doc_id.checked_add(delta) else {
                                break;
                            };
                            next
                        };
                        if (doc_id as usize) >= base_n {
                            break;
                        }
                        if live_mask.as_ref().is_some_and(|m| !m[doc_id as usize]) {
                            continue;
                        }
                        let cand = scratch.candidate_mut(epoch, doc_id);
                        if cand.path_mask & bit == 0 {
                            cand.path_mask |= bit;
                            path_count[term_idx] += 1;
                        }
                    }
                }
                // Definition postings.
                let ds = base.field_def_starts[key_idx] as usize;
                let de = base.field_def_starts[key_idx + 1] as usize;
                if ds < de {
                    let slice = &base.field_def_postings[ds..de];
                    let mut at = 0usize;
                    let mut doc_id = 0u32;
                    let mut first_d = true;
                    while at < slice.len() {
                        let Some(val) = read_varint(slice, &mut at) else {
                            break;
                        };
                        let delta = val >> 1;
                        let exact = (val & 1) != 0;
                        doc_id = if first_d {
                            first_d = false;
                            delta
                        } else {
                            let Some(next) = doc_id.checked_add(delta) else {
                                break;
                            };
                            next
                        };
                        if (doc_id as usize) >= base_n {
                            break;
                        }
                        if live_mask.as_ref().is_some_and(|m| !m[doc_id as usize]) {
                            continue;
                        }
                        let cand = scratch.candidate_mut(epoch, doc_id);
                        if cand.def_any_mask & bit == 0 {
                            cand.def_any_mask |= bit;
                            def_count[term_idx] += 1;
                        }
                        if is_exact_key && exact {
                            cand.def_exact_mask |= bit;
                        }
                    }
                }
                if !allow_prefix {
                    break;
                }
                key_idx += 1;
            }
        }

        // --- 4. Content inverted index lookup (exact BM25 term hashes) ---
        for (term_idx, (&hash, df_slot)) in query.term_hashes[..terms_len]
            .iter()
            .zip(df[..terms_len].iter_mut())
            .enumerate()
        {
            let Some(key_idx) = base.lookup_content_hash(hash) else {
                continue;
            };
            let cs = base.content_starts[key_idx] as usize;
            let ce = base.content_starts[key_idx + 1] as usize;
            let slice = &base.content_postings[cs..ce];
            let mut at = 0usize;
            let mut doc_id = 0u32;
            let mut first = true;
            while at < slice.len() {
                let Some(val) = read_varint(slice, &mut at) else {
                    break;
                };
                let delta = val >> 1;
                let tf = if val & 1 != 0 {
                    let Some(extra) = read_varint(slice, &mut at) else {
                        break;
                    };
                    extra + 2
                } else {
                    1
                };
                doc_id = if first {
                    first = false;
                    delta
                } else {
                    let Some(next) = doc_id.checked_add(delta) else {
                        break;
                    };
                    next
                };
                if (doc_id as usize) >= base_n {
                    break;
                }
                if live_mask.as_ref().is_some_and(|m| !m[doc_id as usize]) {
                    continue;
                }
                *df_slot += 1;
                let cand = scratch.candidate_mut(epoch, doc_id);
                cand.freqs[term_idx] = tf;
            }
        }

        // --- 5. Materialize delta entries (usually 0..50 files) ---
        struct DeltaHitData {
            hits: rank::Hits,
            scan: Option<rank::Scan>,
        }
        let mut delta_hits: Vec<DeltaHitData> = Vec::with_capacity(live_delta.len());
        let mut name_slices: Vec<&[u8]> = Vec::new();
        for entry in &live_delta {
            let (h, sc) = match &entry.kind {
                ScannedKind::Oversized => (
                    hits(&entry.path, &[], &query, &mut scratch.rank_scratch),
                    None,
                ),
                ScannedKind::Text {
                    names,
                    def_bloom,
                    scan,
                    ..
                } => {
                    let may_hit_def = (def_bloom[0] & query.prefix_bloom[0])
                        | (def_bloom[1] & query.prefix_bloom[1])
                        | (def_bloom[2] & query.prefix_bloom[2])
                        | (def_bloom[3] & query.prefix_bloom[3])
                        != 0;
                    let h = if may_hit_def {
                        names.fill(&mut name_slices);
                        hits(&entry.path, &name_slices, &query, &mut scratch.rank_scratch)
                    } else {
                        hits(&entry.path, &[], &query, &mut scratch.rank_scratch)
                    };
                    (h, Some(scan.to_scan(&query)))
                }
                ScannedKind::Binary => unreachable!(),
            };
            let mut pmask = h.path;
            while pmask != 0 {
                let t = pmask.trailing_zeros() as usize;
                pmask &= pmask - 1;
                path_count[t] += 1;
            }
            for &(t, _, _) in &h.definition {
                def_count[usize::from(t)] += 1;
            }
            if let Some(ref s) = sc {
                for (t, _) in s.frequencies.iter_nonzero() {
                    df[t] += 1;
                }
            }
            delta_hits.push(DeltaHitData { hits: h, scan: sc });
        }

        // --- 6. Compute IDF & field rarity ---
        let documents = text_docs.max(1) as f64;
        let average = (total_len as f64 / documents).max(1.0);
        let mut idf = [0.0f64; MAX_TERMS];
        for t in 0..terms_len {
            let with = f64::from(df[t]);
            idf[t] = (1.0 + (documents - with + 0.5) / (with + 0.5)).ln();
        }
        let files_f = visible_count as f64;
        let most = (1.0 + (files_f - 1.0 + 0.5) / 1.5).ln();
        let rarity = |files_with: usize| {
            let with = files_with as f64;
            ((1.0 + (files_f - with + 0.5) / (with + 0.5)).ln() / most).clamp(0.0, 1.0)
        };
        let content_weight = query.content_weight(&path_count);
        let mut path_rarity = [0.0f64; MAX_TERMS];
        let mut definition_rarity = [0.0f64; MAX_TERMS];
        for t in 0..terms_len {
            path_rarity[t] = rarity(path_count[t]);
            definition_rarity[t] = rarity(def_count[t]);
        }

        // --- 7. Score base candidates in-place (avoid moving 144-byte CandidateAccum structs!) ---
        let mut active_base: Vec<(u32, f64, u32)> = Vec::with_capacity(scratch.candidates.len());
        for (cand_idx, cand) in scratch.candidates.iter().enumerate() {
            let doc_id = cand.doc_id;
            let mut score = 0.0;
            if cand.named_kind == 2 {
                score += NAMED;
            } else if cand.named_kind == 1 {
                score += NAMED_BY_FILE_NAME;
            }
            let mut pmask = cand.path_mask;
            while pmask != 0 {
                let t = pmask.trailing_zeros() as usize;
                pmask &= pmask - 1;
                score += query.path_weight(t, path_rarity[t]);
            }
            let mut dmask = cand.def_any_mask;
            while dmask != 0 {
                let t = dmask.trailing_zeros() as usize;
                dmask &= dmask - 1;
                let base_w = if (cand.def_exact_mask & (1u32 << t)) != 0 {
                    EXACT_DEFINITION
                } else {
                    DEFINITION_MATCH
                };
                score += base_w * definition_rarity[t];
            }
            let doc_len_raw = base.lengths[doc_id as usize];
            if doc_len_raw != u32::MAX {
                let length = f64::from(doc_len_raw);
                let mut content = 0.0;
                for (&freq, &term_idf) in cand.freqs[..terms_len].iter().zip(&idf[..terms_len]) {
                    if freq == 0 {
                        continue;
                    }
                    let frequency = f64::from(freq);
                    let part = term_idf * frequency * (K1 + 1.0)
                        / (frequency + K1 * (1.0 - B + B * length / average));
                    content += part;
                }
                score += content_weight * content;
            }
            let path = base.path(doc_id);
            score = query.path_prior(path, cand.named_kind != 0, score);
            if !focus.is_empty() && in_focus(path, focus) {
                score += FOCUS_BOOST;
            }
            if score > 0.0 {
                active_base.push((doc_id, score, cand_idx as u32));
            }
        }
        // Sort compact 16-byte tuples by doc_id so neighbor float summation order is exact!
        active_base.sort_unstable_by_key(|&(doc_id, _, _)| doc_id);

        // --- 8. Score delta entries ---
        let mut delta_direct = vec![0.0f64; live_delta.len()];
        let mut delta_reason: Vec<Option<Reason>> = vec![None; live_delta.len()];
        let mut active_delta: Vec<usize> = Vec::new();
        for (di, (entry, dh)) in live_delta.iter().zip(&delta_hits).enumerate() {
            scratch.path_lower.clear();
            if entry.path.is_ascii() {
                scratch.path_lower.push_str(&entry.path);
                scratch.path_lower.make_ascii_lowercase();
            } else {
                scratch.path_lower.push_str(&entry.path.to_lowercase());
            }
            let file_name = scratch.path_lower.rsplit('/').next().unwrap_or_default();
            let mut score = 0.0;
            let mut best: Option<(f64, Reason)> = None;
            let mut consider = |weight: f64, why: Reason| {
                if best.as_ref().is_none_or(|(known, _)| weight > *known) {
                    best = Some((weight, why));
                }
            };
            let mut named = false;
            if query.lower.contains(scratch.path_lower.as_str()) {
                named = true;
                score += NAMED;
                consider(NAMED, Reason::Named);
            } else if mentions(&query.lower, file_name) {
                named = true;
                score += NAMED_BY_FILE_NAME;
                consider(NAMED_BY_FILE_NAME, Reason::Named);
            }
            let mut pmask = dh.hits.path;
            while pmask != 0 {
                let t = pmask.trailing_zeros() as usize;
                pmask &= pmask - 1;
                let weight = query.path_weight(t, path_rarity[t]);
                score += weight;
                if weight >= FIELD_EVIDENCE {
                    consider(weight, Reason::Path(query.terms[t].clone()));
                }
            }
            let doc_file = is_doc_path(&scratch.path_lower);
            for (t, name, exact) in &dh.hits.definition {
                let t = usize::from(*t);
                let base_w = if *exact {
                    EXACT_DEFINITION
                } else {
                    DEFINITION_MATCH
                };
                let weight = base_w * definition_rarity[t];
                score += weight;
                if weight >= FIELD_EVIDENCE {
                    if doc_file {
                        consider(weight + 0.25, Reason::Heading(name.clone()));
                    } else {
                        let dw = if is_noisy_test_def_name(name) {
                            weight + 0.1
                        } else {
                            weight + 0.5
                        };
                        consider(dw, Reason::Defines(name.clone()));
                    }
                }
            }
            if let Some(ref s) = dh.scan {
                let length = f64::from(s.length);
                let mut content = 0.0;
                let mut strongest: Option<(f64, usize)> = None;
                for (t, freq) in s.frequencies.iter_nonzero() {
                    let frequency = f64::from(freq);
                    let part = idf[t] * frequency * (K1 + 1.0)
                        / (frequency + K1 * (1.0 - B + B * length / average));
                    content += part;
                    if strongest.is_none_or(|(known, _)| part > known) {
                        strongest = Some((part, t));
                    }
                }
                score += content_weight * content;
                if content >= CONTENT_EVIDENCE
                    && let Some((_, t)) = strongest
                {
                    consider(
                        content.min(PATH_MATCH - 0.5),
                        Reason::Mentions(query.terms[t].clone()),
                    );
                }
            }
            score = query.path_prior(&entry.path, named, score);
            if !focus.is_empty() && in_focus(&entry.path, focus) {
                score += FOCUS_BOOST;
            }
            delta_direct[di] = score;
            delta_reason[di] = best.map(|(_, r)| r);
            if score > 0.0 {
                active_delta.push(di);
            }
        }

        let any_active = !active_base.is_empty() || !active_delta.is_empty();
        if !any_active {
            return (query, Vec::new(), visible_count);
        }

        // --- 9. Link graph propagation (CSR fast path) ---
        // Propagate from active base docs to their base neighbors in ascending doc_id order!
        for &(doc_id, direct_score, _) in &active_base {
            let s = base.adj_starts[doc_id as usize] as usize;
            let e = base.adj_starts[doc_id as usize + 1] as usize;
            let nbrs = &base.adj_neighbors[s..e];
            match &live_mask {
                None => {
                    for &nbr in nbrs {
                        if (nbr as usize) < base_n {
                            scratch.add_nbr(epoch, nbr, direct_score);
                        }
                    }
                }
                Some(mask) => {
                    for &nbr in nbrs {
                        if (nbr as usize) < base_n && mask[nbr as usize] {
                            scratch.add_nbr(epoch, nbr, direct_score);
                        }
                    }
                }
            }
        }

        // Propagate edges involving live delta docs (out-edges via `def_owners`, in-edges via
        // `used_by` for replaced base docs whose definition set is unchanged, plus symmetric
        // undirected delta-to-delta edges). Whenever any file's definition set changes
        // (`defs_changed == true`), callers compact cleanly so the CSR link graph is always 100%
        // exact with zero per-query disk I/O.
        let mut delta_nbr = vec![0.0f64; live_delta.len()];
        if !live_delta.is_empty() {
            let mut active_base_map: FxHashMap<u32, f64> =
                FxHashMap::with_capacity_and_hasher(active_base.len(), Default::default());
            for &(doc_id, score, _) in &active_base {
                active_base_map.insert(doc_id, score);
            }

            let mut delta_def_owners: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
            for (di, entry) in live_delta.iter().enumerate() {
                if let ScannedKind::Text { defines, .. } = &entry.kind {
                    for &print in defines.iter() {
                        delta_def_owners.entry(print).or_default().push(di);
                    }
                }
            }

            // Build deduplicated symmetric undirected adjacency lists for all delta docs so mutual
            // delta-to-delta references are counted ONCE (never twice) and base-adjacent delta
            // neighbors accumulate in exact ascending path order (zero floating-point ULP drift).
            let mut delta_adj_base: Vec<Vec<u32>> = vec![Vec::new(); live_delta.len()];
            let mut delta_adj_delta: Vec<Vec<usize>> = vec![Vec::new(); live_delta.len()];
            let mut base_adj_delta: FxHashMap<u32, Vec<usize>> = FxHashMap::default();

            for (di, entry) in live_delta.iter().enumerate() {
                if let ScannedKind::Text { scan, .. } = &entry.kind {
                    for &print in scan.identifiers.iter() {
                        if let Some((cnt, owners)) = base.lookup_def_owners(print) {
                            let extra = delta_def_owners.get(&print).map_or(0, Vec::len);
                            let live_base_cnt = if usize::from(cnt) <= MAX_OWNERS {
                                owners
                                    .iter()
                                    .filter(|&&o| live_mask.as_ref().is_none_or(|m| m[o as usize]))
                                    .count()
                            } else {
                                usize::from(cnt)
                            };
                            if live_base_cnt + extra <= MAX_OWNERS {
                                for &owner in owners {
                                    if live_mask.as_ref().is_none_or(|m| m[owner as usize]) {
                                        delta_adj_base[di].push(owner);
                                    }
                                }
                            }
                        }
                        if let Some(d_owners) = delta_def_owners.get(&print) {
                            let base_cnt = match base.lookup_def_owners(print) {
                                Some((c, owners)) if usize::from(c) <= MAX_OWNERS => owners
                                    .iter()
                                    .filter(|&&o| live_mask.as_ref().is_none_or(|m| m[o as usize]))
                                    .count(),
                                Some((c, _)) => usize::from(c),
                                None => 0,
                            };
                            if base_cnt + d_owners.len() <= MAX_OWNERS {
                                for &other_di in d_owners {
                                    if other_di != di {
                                        delta_adj_delta[di].push(other_di);
                                        delta_adj_delta[other_di].push(di);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(old_bid) = entry.replaces_base {
                    let s = base.used_by_starts[old_bid as usize] as usize;
                    let e = base.used_by_starts[old_bid as usize + 1] as usize;
                    for &user in &base.used_by_neighbors[s..e] {
                        if (user as usize) < base_n
                            && live_mask.as_ref().is_none_or(|m| m[user as usize])
                        {
                            delta_adj_base[di].push(user);
                        }
                    }
                }
            }

            // 1. Compute each delta doc's neighbor sum once in strict ascending path order, and
            //    record active delta neighbors for each touched base doc.
            for di in 0..live_delta.len() {
                delta_adj_base[di].sort_unstable();
                delta_adj_base[di].dedup();
                delta_adj_delta[di].sort_unstable();
                delta_adj_delta[di].dedup();

                if delta_direct[di] > 0.0 {
                    for &b_nbr in &delta_adj_base[di] {
                        base_adj_delta.entry(b_nbr).or_default().push(di);
                    }
                }

                let mut sum = 0.0f64;
                let mut bi = 0usize;
                let mut dj = 0usize;
                let b_list = &delta_adj_base[di];
                let d_list = &delta_adj_delta[di];
                while bi < b_list.len() || dj < d_list.len() {
                    let take_base = match (b_list.get(bi), d_list.get(dj)) {
                        (Some(&b_nbr), Some(&d_nbr)) => {
                            base.path(b_nbr) < live_delta[d_nbr].path.as_str()
                        }
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => break,
                    };
                    if take_base {
                        let b_nbr = b_list[bi];
                        bi += 1;
                        if let Some(&b_score) = active_base_map.get(&b_nbr) {
                            sum += b_score;
                        }
                    } else {
                        let d_nbr = d_list[dj];
                        dj += 1;
                        if delta_direct[d_nbr] > 0.0 {
                            sum += delta_direct[d_nbr];
                        }
                    }
                }
                delta_nbr[di] = sum;
            }

            // 2. For any base doc receiving a delta neighbor contribution, recompute its neighbor
            //    sum in strict ascending path order (merging live base adj + active delta adj) so
            //    even the last IEEE-754 mantissa bit matches cold `crate::rank`!
            for (b_doc, mut d_list) in base_adj_delta {
                d_list.sort_unstable();
                d_list.dedup();
                let s = base.adj_starts[b_doc as usize] as usize;
                let e = base.adj_starts[b_doc as usize + 1] as usize;
                let base_nbrs = &base.adj_neighbors[s..e];
                let mut sum = 0.0f64;
                let mut bi = 0usize;
                let mut dj = 0usize;
                while bi < base_nbrs.len() || dj < d_list.len() {
                    let take_base = match (base_nbrs.get(bi), d_list.get(dj)) {
                        (Some(&bn), Some(&di)) => base.path(bn) < live_delta[di].path.as_str(),
                        (Some(_), None) => true,
                        (None, Some(_)) => false,
                        (None, None) => break,
                    };
                    if take_base {
                        let bn = base_nbrs[bi];
                        bi += 1;
                        if (bn as usize) < base_n
                            && live_mask.as_ref().is_none_or(|m| m[bn as usize])
                            && let Some(&b_score) = active_base_map.get(&bn)
                        {
                            sum += b_score;
                        }
                    } else {
                        let di = d_list[dj];
                        dj += 1;
                        sum += delta_direct[di];
                    }
                }
                scratch.set_nbr(epoch, b_doc, sum);
            }
        }

        // --- 10. Combine direct + neighbor + README bonus for touched docs ONLY ---
        let mut combined: Vec<(RefId, f64)> = Vec::with_capacity(
            active_base.len() + scratch.touched_nbrs.len() + live_delta.len() + 3,
        );

        #[derive(Clone, Copy)]
        enum RefId {
            Base(u32, u32), // (doc_id, cand_idx or u32::MAX)
            Delta(u32),
        }

        let is_readme_base = |doc_id: u32| base.readme_docs.contains(&doc_id);

        // First collect all active base docs, stamping `active_gen` (zero HashSet alloc!).
        for &(doc_id, direct_score, cand_idx) in &active_base {
            scratch.active_gen[doc_id as usize] = epoch;
            let nb = if scratch.nbr_gen[doc_id as usize] == epoch {
                scratch.nbr_score[doc_id as usize]
            } else {
                0.0
            };
            let mut rank = direct_score + 0.1 * nb.min(100.0);
            if is_readme_base(doc_id) {
                rank += 0.5;
            }
            combined.push((RefId::Base(doc_id, cand_idx), rank));
        }
        // Then pure neighbor base docs (direct == 0, nb > 0).
        for &doc_id in &scratch.touched_nbrs {
            if scratch.active_gen[doc_id as usize] == epoch {
                continue;
            }
            scratch.active_gen[doc_id as usize] = epoch;
            let nb = scratch.nbr_score[doc_id as usize];
            let mut rank = 0.1 * nb.min(100.0);
            if is_readme_base(doc_id) {
                rank += 0.5;
            }
            if rank > 0.0 {
                combined.push((RefId::Base(doc_id, u32::MAX), rank));
            }
        }
        // Finally README/AGENTS/CLAUDE docs (direct == 0, nb == 0, bonus == 0.5).
        for &doc_id in &base.readme_docs {
            if live_mask.as_ref().is_some_and(|m| !m[doc_id as usize]) {
                continue;
            }
            if scratch.active_gen[doc_id as usize] != epoch {
                scratch.active_gen[doc_id as usize] = epoch;
                combined.push((RefId::Base(doc_id, u32::MAX), 0.5));
            }
        }
        for (di, entry) in live_delta.iter().enumerate() {
            let mut rank = delta_direct[di] + 0.1 * delta_nbr[di].min(100.0);
            if matches!(entry.path.as_str(), "README.md" | "AGENTS.md" | "CLAUDE.md") {
                rank += 0.5;
            }
            if rank > 0.0 {
                combined.push((RefId::Delta(di as u32), rank));
            }
        }

        let cmp_items = |a: &(RefId, f64), b: &(RefId, f64)| -> std::cmp::Ordering {
            b.1.total_cmp(&a.1).then_with(|| match (a.0, b.0) {
                // Both base docs: `doc_id` order IS path ascending order (zero string compare!).
                (RefId::Base(da, _), RefId::Base(db, _)) => da.cmp(&db),
                (RefId::Base(da, _), RefId::Delta(db)) => {
                    base.path(da).cmp(live_delta[db as usize].path.as_str())
                }
                (RefId::Delta(da), RefId::Base(db, _)) => {
                    live_delta[da as usize].path.as_str().cmp(base.path(db))
                }
                (RefId::Delta(da), RefId::Delta(db)) => da.cmp(&db),
            })
        };

        // When caller only needs top-K (e.g. --agent / --list / ASK), select top-K in O(M)
        // instead of sorting tens of thousands of lower-ranked entries!
        if let Some(k) = top_k
            && combined.len() > k
        {
            combined.select_nth_unstable_by(k, cmp_items);
            combined.truncate(k);
        }
        combined.sort_unstable_by(cmp_items);

        // --- 11. Reconstruct exact `Reason` lazily ONLY until `reasons_target` is satisfied ---
        let mut result = Vec::with_capacity(combined.len());
        let mut def_slices: Vec<&[u8]> = Vec::new();
        let mut reasons_found = 0usize;

        for (ref_id, score) in combined {
            let need_more_reasons = match reasons_target {
                None => true,
                Some((want, _)) => reasons_found < want,
            };
            match ref_id {
                RefId::Base(doc_id, cand_idx) => {
                    let reason = if need_more_reasons && cand_idx != u32::MAX {
                        let cand = scratch.candidates[cand_idx as usize];
                        reconstruct_base_reason(
                            base,
                            &cand,
                            &query,
                            &idf,
                            &path_rarity,
                            &definition_rarity,
                            average,
                            &mut scratch.rank_scratch,
                            &mut scratch.path_lower,
                            &mut def_slices,
                        )
                    } else {
                        None
                    };
                    if reason.is_some()
                        && let Some((_, skip_oversized)) = reasons_target
                        && (!skip_oversized || !base.is_oversized(doc_id))
                    {
                        reasons_found += 1;
                    }
                    result.push(ScoredDoc {
                        doc_id,
                        delta_idx: None,
                        score,
                        reason,
                    });
                }
                RefId::Delta(di) => {
                    let reason = if need_more_reasons {
                        delta_reason[di as usize].take()
                    } else {
                        None
                    };
                    if reason.is_some()
                        && let Some((_, skip_oversized)) = reasons_target
                        && (!skip_oversized
                            || !matches!(live_delta[di as usize].kind, ScannedKind::Oversized))
                    {
                        reasons_found += 1;
                    }
                    result.push(ScoredDoc {
                        doc_id: u32::MAX,
                        delta_idx: Some(di),
                        score,
                        reason,
                    });
                }
            }
        }

        // Shrink oversized temporary candidate buffers after dense queries so scratch RAM stays bounded.
        if scratch.candidates.capacity() > 8_192 {
            scratch.candidates = Vec::new();
        }
        if scratch.touched_nbrs.capacity() > 8_192 {
            scratch.touched_nbrs = Vec::new();
        }
        (query, result, visible_count)
    }

    /// Returns the path, size, and whether oversized for a [`ScoredDoc`].
    fn resolve_scored<'a>(
        &'a self,
        sd: &ScoredDoc,
        live_delta: &[&'a DeltaEntry],
    ) -> (&'a str, u64, bool) {
        match sd.delta_idx {
            None => (
                self.base.path(sd.doc_id),
                self.base.size(sd.doc_id),
                self.base.is_oversized(sd.doc_id),
            ),
            Some(di) => {
                let entry = live_delta[di as usize];
                (
                    entry.path.as_str(),
                    entry.stamp.size,
                    matches!(entry.kind, ScannedKind::Oversized),
                )
            }
        }
    }

    /// Returns the sorted list of live delta entries (matching `query_ranked`'s `delta_idx` order).
    fn sorted_live_delta(&self, config: &Config) -> Vec<&DeltaEntry> {
        let has_filters = config.has_path_filters();
        let mut live_delta: Vec<&DeltaEntry> = self
            .delta
            .values()
            .filter(|e| {
                !matches!(e.kind, ScannedKind::Binary)
                    && (!has_filters || !config.ignores_path(&e.path))
            })
            .collect();
        live_delta.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        live_delta
    }

    /// Fast `--list` ranking: computes ONLY top `limit` matching files with exact scores and
    /// reasons without cloning all file paths.
    #[cfg(feature = "cli")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rank_top(
        &self,
        question: &str,
        extensions: &HashSet<String>,
        focus: &[String],
        config: &Config,
        limit: usize,
        scratch: &mut QueryScratch,
    ) -> Vec<Ranked> {
        let (_query, scored, _visible) = self.query_ranked(
            question,
            extensions,
            focus,
            config,
            Some(limit),
            Some((limit, false)),
            scratch,
        );
        let live_delta = self.sorted_live_delta(config);
        scored
            .into_iter()
            .take(limit)
            .map(|sd| {
                let (path, _, _) = self.resolve_scored(&sd, &live_delta);
                Ranked {
                    path: path.to_owned(),
                    score: sd.score,
                    reason: sd.reason.map(|r| r.describe_with(config)),
                }
            })
            .collect()
    }

    /// Full `rank()` result (all live visible files, best first, matching `wherein::rank`).
    pub(crate) fn rank_all(
        &self,
        question: &str,
        extensions: &HashSet<String>,
        focus: &[String],
        config: &Config,
        scratch: &mut QueryScratch,
    ) -> Vec<Ranked> {
        let (_query, scored, visible_count) =
            self.query_ranked(question, extensions, focus, config, None, None, scratch);
        let live_delta = self.sorted_live_delta(config);
        let has_filters = config.has_path_filters();

        let mut seen_base = vec![false; self.base.doc_count];
        let mut seen_delta = vec![false; live_delta.len()];
        let mut out = Vec::with_capacity(visible_count);

        for sd in scored {
            let (path, _, _) = self.resolve_scored(&sd, &live_delta);
            match sd.delta_idx {
                None => seen_base[sd.doc_id as usize] = true,
                Some(di) => seen_delta[di as usize] = true,
            }
            out.push(Ranked {
                path: path.to_owned(),
                score: sd.score,
                reason: sd.reason.map(|r| r.describe_with(config)),
            });
        }

        // Append zero-score files in ascending path order (merge base + delta in O(N)).
        let mut bi = 0usize;
        let mut di = 0usize;
        let base_n = self.base.doc_count;
        while bi < base_n || di < live_delta.len() {
            while bi < base_n
                && (seen_base[bi]
                    || self.dead_base.contains(&(bi as u32))
                    || (has_filters && config.ignores_path(self.base.path(bi as u32))))
            {
                bi += 1;
            }
            while di < live_delta.len() && seen_delta[di] {
                di += 1;
            }
            match (bi < base_n, di < live_delta.len()) {
                (true, true) => {
                    let bp = self.base.path(bi as u32);
                    let dp = live_delta[di].path.as_str();
                    if bp <= dp {
                        out.push(Ranked {
                            path: bp.to_owned(),
                            score: 0.0,
                            reason: None,
                        });
                        bi += 1;
                    } else {
                        out.push(Ranked {
                            path: dp.to_owned(),
                            score: 0.0,
                            reason: None,
                        });
                        di += 1;
                    }
                }
                (true, false) => {
                    out.push(Ranked {
                        path: self.base.path(bi as u32).to_owned(),
                        score: 0.0,
                        reason: None,
                    });
                    bi += 1;
                }
                (false, true) => {
                    out.push(Ranked {
                        path: live_delta[di].path.clone(),
                        score: 0.0,
                        reason: None,
                    });
                    di += 1;
                }
                (false, false) => break,
            }
        }
        out
    }

    /// Builds a [`Selection`] directly from the inverted index, delegating all map rendering,
    /// outlines, seeds, confined `DirCursor` rereads, control stripping, 34-rule redaction,
    /// excerpting, and fence widening to [`crate::context::render_selection`].
    ///
    /// When `populate_files_list` is `false` (CLI text mode), skips cloning path `String`s into
    /// `Selection::files` while returning the exact same `text()`, `seeds()`, `attached()`, and
    /// `visible_count`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_selection(
        &self,
        root: &Path,
        question: &str,
        extensions: &HashSet<String>,
        focus: &[String],
        budget: Budget,
        config: &Config,
        omitted_files: usize,
        populate_files_list: bool,
        scratch: &mut QueryScratch,
    ) -> (Selection, usize) {
        let reasons_target = if budget.attached == 0 {
            (5, false)
        } else {
            (budget.attached, true)
        };
        let (asked, scored, visible_count) = self.query_ranked(
            question,
            extensions,
            focus,
            config,
            None,
            Some(reasons_target),
            scratch,
        );
        if visible_count == 0 {
            return (Selection::default(), 0);
        }

        let live_delta = self.sorted_live_delta(config);
        let ranked: Vec<RankedItem<'_>> = scored
            .iter()
            .map(|sd| {
                let (path, size, is_oversized) = self.resolve_scored(sd, &live_delta);
                RankedItem {
                    path,
                    size,
                    score: sd.score,
                    readable: !is_oversized,
                    reason: sd.reason.as_ref(),
                }
            })
            .collect();

        // Track scored base/delta IDs so the relevance-mode tail iterator yields only remaining
        // zero-score live paths in ascending path order without allocating all paths.
        let mut seen_base = FxHashSet::default();
        let mut seen_delta = FxHashSet::default();
        if budget.attached == 0 {
            seen_base.reserve(scored.len());
            for sd in &scored {
                match sd.delta_idx {
                    None => {
                        seen_base.insert(sd.doc_id);
                    }
                    Some(di) => {
                        seen_delta.insert(di);
                    }
                }
            }
        }

        let has_filters = config.has_path_filters();
        let tail_paths = || {
            LivePathIter::new(
                self,
                &live_delta,
                config,
                has_filters,
                Some(&seen_base),
                Some(&seen_delta),
            )
        };
        let ask_map = || {
            let can_cache = self.dead_base.is_empty()
                && live_delta.is_empty()
                && !has_filters
                && omitted_files == 0
                && budget.map == Budget::ASK.map;
            if can_cache {
                self.base
                    .cached_ask_map
                    .get_or_init(|| {
                        context::render_ask_map(
                            self.base.doc_count,
                            || (0..self.base.doc_count).map(|i| self.base.path(i as u32)),
                            Budget::ASK.map,
                            0,
                        )
                    })
                    .clone()
            } else {
                context::render_ask_map(
                    visible_count,
                    || LivePathIter::new(self, &live_delta, config, has_filters, None, None),
                    budget.map,
                    omitted_files,
                )
            }
        };

        let selection = context::render_selection(
            root,
            &asked,
            visible_count,
            &ranked,
            tail_paths,
            ask_map,
            || self.all_live_paths(config, &live_delta),
            budget,
            config,
            omitted_files,
            populate_files_list,
        );
        (selection, visible_count)
    }

    fn all_live_paths(&self, config: &Config, live_delta: &[&DeltaEntry]) -> Vec<String> {
        let has_filters = config.has_path_filters();
        let mut out = Vec::with_capacity(self.live_doc_count());
        let mut bi = 0usize;
        let mut di = 0usize;
        let base_n = self.base.doc_count;
        while bi < base_n || di < live_delta.len() {
            while bi < base_n
                && (self.dead_base.contains(&(bi as u32))
                    || (has_filters && config.ignores_path(self.base.path(bi as u32))))
            {
                bi += 1;
            }
            match (bi < base_n, di < live_delta.len()) {
                (true, true) => {
                    let bp = self.base.path(bi as u32);
                    let dp = live_delta[di].path.as_str();
                    if bp <= dp {
                        out.push(bp.to_owned());
                        bi += 1;
                    } else {
                        out.push(dp.to_owned());
                        di += 1;
                    }
                }
                (true, false) => {
                    out.push(self.base.path(bi as u32).to_owned());
                    bi += 1;
                }
                (false, true) => {
                    out.push(live_delta[di].path.clone());
                    di += 1;
                }
                (false, false) => break,
            }
        }
        out
    }
}

/// Zero-allocation sorted merge iterator over live visible base + delta paths, optionally skipping
/// already-ranked entries.
struct LivePathIter<'a> {
    index: &'a InvertedIndex,
    live_delta: &'a [&'a DeltaEntry],
    config: &'a Config,
    has_filters: bool,
    skip_base: Option<&'a FxHashSet<u32>>,
    skip_delta: Option<&'a FxHashSet<u32>>,
    bi: usize,
    di: usize,
}

impl<'a> LivePathIter<'a> {
    fn new(
        index: &'a InvertedIndex,
        live_delta: &'a [&'a DeltaEntry],
        config: &'a Config,
        has_filters: bool,
        skip_base: Option<&'a FxHashSet<u32>>,
        skip_delta: Option<&'a FxHashSet<u32>>,
    ) -> Self {
        Self {
            index,
            live_delta,
            config,
            has_filters,
            skip_base,
            skip_delta,
            bi: 0,
            di: 0,
        }
    }
}

impl<'a> Iterator for LivePathIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let base_n = self.index.base.doc_count;
        while self.bi < base_n {
            let bid = self.bi as u32;
            if self.index.dead_base.contains(&bid)
                || self.skip_base.is_some_and(|s| s.contains(&bid))
                || (self.has_filters && self.config.ignores_path(self.index.base.path(bid)))
            {
                self.bi += 1;
            } else {
                break;
            }
        }
        while self.di < self.live_delta.len() {
            let did = self.di as u32;
            if self.skip_delta.is_some_and(|s| s.contains(&did)) {
                self.di += 1;
            } else {
                break;
            }
        }
        match (self.bi < base_n, self.di < self.live_delta.len()) {
            (true, true) => {
                let bp = self.index.base.path(self.bi as u32);
                let dp = self.live_delta[self.di].path.as_str();
                if bp <= dp {
                    self.bi += 1;
                    Some(bp)
                } else {
                    self.di += 1;
                    Some(dp)
                }
            }
            (true, false) => {
                let bp = self.index.base.path(self.bi as u32);
                self.bi += 1;
                Some(bp)
            }
            (false, true) => {
                let dp = self.live_delta[self.di].path.as_str();
                self.di += 1;
                Some(dp)
            }
            (false, false) => None,
        }
    }
}

#[inline]
fn partition_field_keys(base: &BaseIndex, lo: usize, hi: usize, target: &[u8]) -> usize {
    let mut l = lo;
    let mut r = hi;
    while l < r {
        let m = l + (r - l) / 2;
        if base.field_key(m) < target {
            l = m + 1;
        } else {
            r = m;
        }
    }
    l - lo
}

/// Finds all base docs matching `NAMED` (`question.lower.contains(path_lower)`) or
/// `NAMED_BY_FILE_NAME` (`mentions(&question.lower, file_name)`) in O(query_len).
fn find_named_base_docs(
    base: &BaseIndex,
    query: &Query,
    live_mask: Option<&[bool]>,
    epoch: u32,
    scratch: &mut QueryScratch,
) {
    let q = query.lower.as_str();
    if q.is_empty() {
        return;
    }

    let check_doc = |doc_id: u32, scratch: &mut QueryScratch| {
        if live_mask.is_some_and(|m| !m[doc_id as usize]) {
            return;
        }
        let path = base.path(doc_id);
        scratch.path_lower.clear();
        if path.is_ascii() {
            scratch.path_lower.push_str(path);
            scratch.path_lower.make_ascii_lowercase();
        } else {
            scratch.path_lower.push_str(&path.to_lowercase());
        }
        let file_name = scratch.path_lower.rsplit('/').next().unwrap_or_default();
        let kind = if q.contains(scratch.path_lower.as_str()) {
            2
        } else if mentions(q, file_name) {
            1
        } else {
            0
        };
        if kind != 0 {
            let cand = scratch.candidate_mut(epoch, doc_id);
            if kind > cand.named_kind {
                cand.named_kind = kind;
            }
        }
    };

    // 1. Root-level docs and unusual basenames checked directly (typically < 30 files).
    for &doc_id in &base.root_docs {
        check_doc(doc_id, scratch);
    }
    for &doc_id in &base.special_basename_docs {
        check_doc(doc_id, scratch);
    }

    // 2. Scan candidate filename chunks in `query.lower` and look up in `basename_hashes`.
    let qbytes = q.as_bytes();
    let mut probed: FxHashSet<u64> = FxHashSet::default();
    let mut probe_slice = |slice: &str, scratch: &mut QueryScratch| {
        if slice.len() < 2 {
            return;
        }
        let h = fnv1a_64(slice.as_bytes());
        if !probed.insert(h) {
            return;
        }
        if let Some(docs) = base.lookup_basename_hash(h) {
            for &doc_id in docs {
                check_doc(doc_id, scratch);
            }
        }
    };

    // Split only on characters excluded from normal basename hashing (whitespace, `/`, `\`, quotes,
    // `:`) so filenames containing brackets/parens/punctuation (like `[id].tsx`, `[...slug].ts`)
    // stay intact, then probe every sub-slice bounded by `!is_mention_word_char` (matching
    // `**Dockerfile**`, `@Dockerfile`, `(foo.rs, bar.rs)`, `([id].tsx)`, etc. identically to cold
    // `rank::mentions`).
    let mut start = 0usize;
    let is_sep =
        |b: u8| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'"' | b'\'' | b'`' | b':');
    while start < qbytes.len() {
        while start < qbytes.len() && is_sep(qbytes[start]) {
            start += 1;
        }
        let mut end = start;
        while end < qbytes.len() && !is_sep(qbytes[end]) {
            end += 1;
        }
        if end > start {
            let chunk = &q[start..end];
            probe_slice(chunk, scratch);
            // Collect ALL non-word boundaries in `chunk` (uncapped, so arbitrarily long Java/JS
            // stack-trace lines still probe their tail), and scan bounded windows up to 16
            // boundary steps wide (O(N) linear time, covering filenames like `[...slug].test.tsx`,
            // `OrderController.java`, `**Dockerfile**`, `@Dockerfile`, etc.).
            let mut bounds: Vec<usize> = Vec::with_capacity(16);
            bounds.push(0);
            for (off, ch) in chunk.char_indices() {
                if !is_mention_word_char(ch) {
                    if off > 0 && *bounds.last().unwrap() != off {
                        bounds.push(off);
                    }
                    let after = off + ch.len_utf8();
                    if after < chunk.len() && *bounds.last().unwrap() != after {
                        bounds.push(after);
                    }
                }
            }
            if *bounds.last().unwrap() != chunk.len() {
                bounds.push(chunk.len());
            }
            let nb = bounds.len();
            if nb > 2 {
                const MAX_WINDOW: usize = 16;
                for a in 0..nb {
                    let b_end = nb.min(a + 1 + MAX_WINDOW);
                    for b in (a + 1)..b_end {
                        if a == 0 && b + 1 == nb {
                            continue;
                        }
                        let sub = &chunk[bounds[a]..bounds[b]];
                        if sub.len() >= 2 {
                            probe_slice(sub, scratch);
                        }
                    }
                }
            }
        }
        start = end;
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_base_reason<'a>(
    base: &'a BaseIndex,
    cand: &CandidateAccum,
    query: &Query,
    idf: &[f64; MAX_TERMS],
    path_rarity: &[f64; MAX_TERMS],
    definition_rarity: &[f64; MAX_TERMS],
    average: f64,
    rank_scratch: &mut Scratch,
    path_lower: &mut String,
    def_slices: &mut Vec<&'a [u8]>,
) -> Option<Reason> {
    let doc_id = cand.doc_id;
    let path = base.path(doc_id);
    path_lower.clear();
    if path.is_ascii() {
        path_lower.push_str(path);
        path_lower.make_ascii_lowercase();
    } else {
        path_lower.push_str(&path.to_lowercase());
    }
    let mut best: Option<(f64, Reason)> = None;
    let mut consider = |weight: f64, why: Reason| {
        if best.as_ref().is_none_or(|(known, _)| weight > *known) {
            best = Some((weight, why));
        }
    };
    if cand.named_kind == 2 {
        consider(NAMED, Reason::Named);
    } else if cand.named_kind == 1 {
        consider(NAMED_BY_FILE_NAME, Reason::Named);
    }
    let mut pmask = cand.path_mask;
    while pmask != 0 {
        let t = pmask.trailing_zeros() as usize;
        pmask &= pmask - 1;
        let weight = query.path_weight(t, path_rarity[t]);
        if weight >= FIELD_EVIDENCE {
            consider(weight, Reason::Path(query.terms[t].clone()));
        }
    }
    if cand.def_any_mask != 0 {
        let doc_file = is_doc_path(path_lower);
        base.fill_def_names(doc_id, def_slices);
        let h = hits(path, def_slices, query, rank_scratch);
        for (term_index, name, exact) in h.definition {
            let t = usize::from(term_index);
            let base_w = if exact {
                EXACT_DEFINITION
            } else {
                DEFINITION_MATCH
            };
            let weight = base_w * definition_rarity[t];
            if weight >= FIELD_EVIDENCE {
                if doc_file {
                    consider(weight + 0.25, Reason::Heading(name));
                } else {
                    let dw = if is_noisy_test_def_name(&name) {
                        weight + 0.1
                    } else {
                        weight + 0.5
                    };
                    consider(dw, Reason::Defines(name));
                }
            }
        }
    }
    let doc_len_raw = base.lengths[doc_id as usize];
    if doc_len_raw != u32::MAX {
        let length = f64::from(doc_len_raw);
        let mut content = 0.0;
        let mut strongest: Option<(f64, usize)> = None;
        for (t, (&freq, &term_idf)) in cand.freqs[..query.terms.len()]
            .iter()
            .zip(&idf[..query.terms.len()])
            .enumerate()
        {
            if freq == 0 {
                continue;
            }
            let frequency = f64::from(freq);
            let part = term_idf * frequency * (K1 + 1.0)
                / (frequency + K1 * (1.0 - B + B * length / average));
            content += part;
            if strongest.is_none_or(|(known, _)| part > known) {
                strongest = Some((part, t));
            }
        }
        if content >= CONTENT_EVIDENCE
            && let Some((_, t)) = strongest
        {
            consider(
                content.min(PATH_MATCH - 0.5),
                Reason::Mentions(query.terms[t].clone()),
            );
        }
    }
    best.map(|(_, why)| why)
}
