// SPDX-License-Identifier: Apache-2.0

//! Stat-validated incremental reconciliation of [`InvertedIndex`] against an updated path list,
//! re-reading only changed or newly added files through a confined `DirCursor`.

use std::{
    path::Path,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use rustc_hash::FxHashSet;

use crate::{
    index::read_budget,
    rank::CacheScratch,
    read::{RootDir, parallel_indexed_io},
};

use super::{
    DeltaEntry, InvertedIndex, ScannedFile, ScannedKind, build::scanned_file_est_bytes,
    def_set_hash,
};

impl InvertedIndex {
    /// Reconciles the entire index against a full sorted listing `paths` using parallel `statat`
    /// through `DirCursor`, re-reading ONLY changed or newly added files.
    #[cfg(test)]
    pub(crate) fn reconcile_with_listing(&mut self, root: &Path, paths: &[String]) -> bool {
        self.reconcile_with_listing_bounded(root, paths, None)
    }

    /// Reconciles the entire index against `paths` while enforcing an optional memory budget
    /// `max_bytes`. Aborts parallel scanning early and returns `false` (leaving callers to drop
    /// and rebuild or fall back to stateless cold scans) if newly scanned files exceed `cap / 2`.
    pub(crate) fn reconcile_with_listing_bounded(
        &mut self,
        root: &Path,
        paths: &[String],
        max_bytes: Option<usize>,
    ) -> bool {
        enum Check {
            UnchangedBase(u32),
            UnchangedBinary,
            UnchangedDelta,
            Removed(Option<u32>),
            Scanned(Option<u32>, Box<ScannedFile>),
            Aborted,
        }

        if let Some(cap) = max_bytes
            && cap == 0
        {
            return false;
        }
        let Some(root_dir) = RootDir::open(root) else {
            return true;
        };
        let budget = read_budget(paths.len());
        let scan_limit = max_bytes.map(|cap| (cap / 2).max(1));
        let scanned_bytes = AtomicUsize::new(0);
        let aborted = AtomicBool::new(false);
        let base = &self.base;
        let delta = &self.delta;

        let checks = parallel_indexed_io(
            paths,
            || (Vec::new(), CacheScratch::default(), root_dir.cursor()),
            |(bytes, scratch, cursor), _pos, path| {
                if aborted.load(Ordering::Relaxed) {
                    return Check::Aborted;
                }
                let base_id = base.find_doc(path);
                let Some(stamp) = cursor.stat_regular(path) else {
                    return Check::Removed(base_id);
                };
                if let Some(existing) = delta.get(path)
                    && existing.stamp.matches(&stamp)
                {
                    return Check::UnchangedDelta;
                }
                if let Some(bid) = base_id
                    && !delta.contains_key(path)
                    && base.stamp(bid).matches(&stamp)
                {
                    return Check::UnchangedBase(bid);
                }
                if base_id.is_none()
                    && !delta.contains_key(path)
                    && base.find_binary(path).is_some_and(|bs| bs.matches(&stamp))
                {
                    return Check::UnchangedBinary;
                }
                match ScannedFile::scan_from_cursor(cursor, path, &budget, bytes, scratch) {
                    Some(sf) => {
                        if let Some(limit) = scan_limit {
                            let est = scanned_file_est_bytes(&sf);
                            if scanned_bytes.fetch_add(est, Ordering::Relaxed) + est > limit {
                                aborted.store(true, Ordering::Relaxed);
                                return Check::Aborted;
                            }
                        }
                        Check::Scanned(base_id, Box::new(sf))
                    }
                    None => Check::Removed(base_id),
                }
            },
        );
        if aborted.load(Ordering::Relaxed) {
            return false;
        }

        let mut seen_base = vec![false; self.base.doc_count];
        let mut live_delta_paths: FxHashSet<&str> = FxHashSet::default();

        for (path, check) in paths.iter().zip(checks) {
            match check {
                Check::Aborted => return false,
                Check::UnchangedBase(bid) => {
                    seen_base[bid as usize] = true;
                    let _ = self.dead_base.remove(&bid);
                }
                Check::UnchangedBinary => {}
                Check::UnchangedDelta => {
                    live_delta_paths.insert(path.as_str());
                }
                Check::Removed(base_id) => {
                    if let Some(bid) = base_id
                        && self.dead_base.insert(bid)
                        && self.base.def_hash(bid) != 0
                    {
                        self.defs_changed = true;
                    }
                    if let Some(old_delta) = self.delta.remove(path)
                        && let ScannedKind::Text { defines, .. } = &old_delta.kind
                        && !defines.is_empty()
                    {
                        self.defs_changed = true;
                    }
                }
                Check::Scanned(base_id, sf) => {
                    if let Some(bid) = base_id {
                        self.dead_base.insert(bid);
                    }
                    let new_def_hash = match &sf.kind {
                        ScannedKind::Text { defines, .. } => def_set_hash(defines),
                        _ => 0,
                    };
                    let prev_def_hash = base_id.map_or(0, |bid| self.base.def_hash(bid));
                    if new_def_hash != prev_def_hash {
                        self.defs_changed = true;
                    }
                    live_delta_paths.insert(path.as_str());
                    self.delta.insert(
                        path.clone(),
                        DeltaEntry {
                            path: sf.path,
                            stamp: sf.stamp,
                            replaces_base: base_id,
                            kind: sf.kind,
                        },
                    );
                }
            }
        }

        // Mark any base docs not in `paths` as dead.
        for (bid, &seen) in seen_base.iter().enumerate() {
            let bid = bid as u32;
            if !seen && !self.dead_base.contains(&bid) {
                self.dead_base.insert(bid);
                if self.base.def_hash(bid) != 0 {
                    self.defs_changed = true;
                }
            }
        }
        // Prune delta entries not in `paths`.
        let mut pruned_had_defs = false;
        self.delta.retain(|p, entry| {
            let keep = live_delta_paths.contains(p.as_str());
            if !keep
                && let ScannedKind::Text { defines, .. } = &entry.kind
                && !defines.is_empty()
            {
                pruned_had_defs = true;
            }
            keep
        });
        if pruned_had_defs {
            self.defs_changed = true;
        }
        true
    }
}
