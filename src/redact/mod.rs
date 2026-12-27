// SPDX-License-Identifier: Apache-2.0

//! Values that look like credentials, replaced before text leaves the machine or is stored.
//!
//! This is pattern matching, not a guarantee: a secret in a shape these rules do not know passes
//! through. The rules favour precision, because redacting ordinary text would make it harder to
//! read for little gain.

mod scanners;

use std::{
    borrow::Cow,
    sync::{LazyLock, OnceLock},
};

use aho_corasick::AhoCorasick;
use regex::Regex;

use scanners::{
    each_bare_bearer, each_call_secret, each_client_password, each_curl_password,
    each_declared_secret, each_directive_secret, each_expansion_default, each_flag_secret,
    each_header_secret, each_markup_secret, each_named_value, each_operator_default,
    each_or_default, each_quoted_key_value, each_secure_string, each_sensitive_assignment,
    each_sql_password, each_yaml_block_secret, may_match_auth_header, may_match_twilio_sk,
    may_match_url_password, may_match_word_prefix, may_match_xox, replace_spans,
};

pub(crate) const MARK: &str = "[redacted]";
const MARK_KEEP_1: &str = "${1}[redacted]";
const MARK_KEEP_2: &str = "${1}[redacted]${2}";

/// Reference grammar for a string literal in the languages projects are written in: JSON held in a
/// string, Rust raw strings (here up to `##`), triple-quoted strings, and quoted strings with an
/// optional prefix, whose escaped or doubled quotes do not close them unless nothing else does.
macro_rules! string_literal {
    () => {
        concat!(
            r#"\\"[^"\n]*"|\\'[^'\n]*'"#,
            r###"|[BbCc]?[Rr](?s:#".*?(?:"#|\z)|##".*?(?:"##|\z))"###,
            r#"|(?:[BbCcFfLlNnRrUu@$#]|[BbCcFf][Rr]|[Rr][BbFf]|[Uu]8|\$@|@\$)?"#,
            r#"(?:(?s:""".*?(?:"""|\z)|'''.*?(?:'''|\z))"#,
            r#"|"(?:\\[^\n]|""|[^"\\\n])*"|"[^"\n]*""#,
            r#"|'(?:\\[^\n]|''|[^'\\\n])*'|'[^'\n]*')"#,
        )
    };
}

const PATTERNS: &[&str] = &[
    // 0: A private key, through its end line or, for output that was cut off, to the end.
    // Non-greedy `*?` ensures two private keys in one file do not swallow code between them.
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
    // 1..10: Cloud, source-host, AI, and package tokens with fixed prefixes (greedy token bodies
    // so the entire secret is replaced rather than leaving a trailing suffix exposed).
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\bxox[a-eprs]-[A-Za-z0-9%-]{10,}\b",
    r"\bAIza[0-9A-Za-z_-]{35,}\b",
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}\b",
    // 10: A signed web token: three long base64url parts, the first starting with a JSON brace.
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    // 11: The credential of an Authorization header, keeping the header and its scheme.
    r#"(?i)((?-u:\b)authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|apikey)\s+)[^\s"']+"#,
    // 12: A password in a URL, keeping the user, which may be empty, and the host. The password may
    // hold an unescaped `@`.
    r#"(?i)((?-u:\b[a-z][a-z0-9+.-]*)://[^\s/:@]*:)[^\s/@]+(?:@[^\s/@"'`<>,;)\]?\x23]+)*(@)"#,
    // 13..22: Additional high-signal provider tokens and webhook URLs.
    r"\bpypi-[A-Za-z0-9_-]{50,}\b",
    r"\bhf_[A-Za-z0-9]{20,}\b",
    r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
    r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}\b",
    r"\bdo[por]_v1_[a-f0-9]{64}\b",
    r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b",
    r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b",
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
    r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}",
    // 22: Twilio API Key SID (`SK` followed by 32 hex characters).
    r"\bSK[0-9a-fA-F]{32}\b",
    // 23..29: Google OAuth access tokens, Stripe webhook signing secrets, Slack app-level tokens,
    // Atlassian API tokens, Grafana service-account and cloud tokens, Linear API keys, and
    // Doppler tokens.
    r"\bya29\.[0-9A-Za-z_-]{20,}",
    r"\bwhsec_[A-Za-z0-9+/=]{24,}",
    r"\bxapp-[0-9]+-[A-Za-z0-9-]{20,}\b",
    r"\bATATT[A-Za-z0-9_=-]{40,}",
    r"\b(?:glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/]{32,}={0,2})",
    r"\blin_(?:api|oauth)_[A-Za-z0-9]{32,}\b",
    r"\bdp\.(?:st|ct|sa|scim|audit|pt)\.[A-Za-z0-9_.-]{40,}",
    // 30..42: Other GitLab tokens, age identities, Docker Hub, RubyGems, Tailscale, Groq, xAI, Google
    // OAuth client secrets, Notion, Figma, Sentry, Supabase, and Perplexity.
    r"\bgl(?:agent|cbt|dt|ffct|ft|imt|oas|ptt|rt|soat)-[A-Za-z0-9_.-]{20,}",
    r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}",
    r"\bdckr_[op]at_[A-Za-z0-9_-]{24,}",
    r"\brubygems_[a-f0-9]{48}",
    r"\btskey-[a-z]+-[A-Za-z0-9]+-[A-Za-z0-9]{20,}",
    r"\bgsk_[A-Za-z0-9]{40,}",
    r"\bxai-[A-Za-z0-9]{60,}",
    r"\bGOCSPX-[A-Za-z0-9_-]{24,}",
    r"\bntn_[A-Za-z0-9]{40,}",
    r"\bfigd_[A-Za-z0-9_-]{40,}",
    r"\bsntrys_[A-Za-z0-9+/=_-]{40,}",
    r"\bsbp_[a-f0-9]{40}",
    r"\bpplx-[A-Za-z0-9]{40,}",
    // 43..46: Databricks, Telegram bot, and Replicate tokens.
    r"\bdapi[a-f0-9]{32}",
    r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}",
    r"\br8_[A-Za-z0-9]{37}",
    // 46..57: New Relic, PlanetScale, EasyPost, Square, HubSpot, Fly.io, 1Password service account,
    // Amazon Bedrock and Typeform tokens, Google OAuth refresh tokens, and the private part of a
    // PuTTY key.
    r"\bNRAK-[A-Z0-9]{27}\b",
    r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.=-]{32,}",
    r"\bEZ[AT]K[A-Za-z0-9]{54}\b",
    r"\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}",
    r"\bpat-(?:na|eu)[0-9]-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b",
    r"\bfm[12]_[A-Za-z0-9+/_-]{100,}={0,2}",
    r"\bops_eyJ[A-Za-z0-9+/_-]{200,}={0,2}",
    r"\bABSK[A-Za-z0-9+/]{100,}={0,2}",
    r"\btfp_[A-Za-z0-9_.-]{50,}",
    r"\b1//0[A-Za-z0-9_-]{60,}",
    r"(Private-Lines: [0-9]+\r?\n)[A-Za-z0-9+/=]+(?:\r?\n[A-Za-z0-9+/=]+)*(\r?\nPrivate-MAC|\s*\z)",
    // 57: The signature of an Azure shared access URL, which grants access on its own.
    r"([?&;]sig=)[A-Za-z0-9%+/_-]{40,}={0,2}",
    // 58: A bare `Bearer <token>` outside an `Authorization:` header. The zero-regex scanner
    // `each_bare_bearer` also skips all-lowercase English words (e.g. `bearer responsibilities`).
    r#"(?i)((?-u:\b)bearer[ \t]+)[A-Za-z0-9._~+/=-]{16,}"#,
    // 59: A value assigned to a name that ends in a sensitive word (`KEY`: snake, kebab, dotted,
    // camelCase or PascalCase), as in an environment dump,
    // connection string, or config file. `max_tokens: 4096` does not end in one, so it is left
    // alone. The scanner in `each_sensitive_assignment` also skips obvious code syntax (type
    // annotations, function calls, comparison operators, and inline prose) so ordinary source code
    // is not mangled.
    concat!(
        r#"((?:(?i-u:\b(?:[a-z0-9]*[_.-])*(?:secret|token|password|passwd|passphrase|pwd|db[_-]?pass|(?:smtp|email|mail|mysql|postgres|redis|ftp|ssh|sudo|become)[_-]?pass|(?:api|access|account|private|secret|signing|encryption|master|session|auth|client|hmac|webhook|app)[_-]?key|secret[_-]?key[_-]?base|credentials?))|(?-u:[A-Za-z0-9])(?:S(?i-u:ecret|ecret[_-]?key|ecret[_-]?key[_-]?base|igning[_-]?key|ession[_-]?key|mtp[_-]?pass|sh[_-]?pass|udo[_-]?pass)|B(?i-u:ecome[_-]?pass)|T(?i-u:oken)|P(?i-u:assword|asswd|assphrase|wd|rivate[_-]?key|ostgres[_-]?pass)|D(?i-u:b[_-]?pass)|A(?i-u:pi[_-]?key|ccess[_-]?key|ccount[_-]?key|uth[_-]?key|pp[_-]?key)|E(?i-u:ncryption[_-]?key|mail[_-]?pass)|M(?i-u:aster[_-]?key|(?:ail|ysql)[_-]?pass)|R(?i-u:edis[_-]?pass)|F(?i-u:tp[_-]?pass)|C(?i-u:lient[_-]?key|redentials?)|H(?i-u:mac[_-]?key)|W(?i-u:ebhook[_-]?key)))(?:[_-]?[0-9]{1,2}|[_-](?i-u:prod|production|staging|stage|dev|test|live))?(?:\\?["'])?\s*[=:]\s*)(?:(?:"#,
        string_literal!(),
        r#")(?:\s*\+\s*(?:"#,
        string_literal!(),
        r#"))*|`(?:\\[\s\S]|[^`\\])*`|`[^`\n]*`|[^\s"';]+)"#
    ),
];

const REPLACEMENTS: &[&str] = &[
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK_KEEP_1,
    MARK_KEEP_2,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK,
    MARK_KEEP_2,
    MARK_KEEP_1,
    MARK_KEEP_1,
    MARK_KEEP_1,
];

const FIXED_RULE_COUNT: usize = PATTERNS.len() - 2;
const AUTH_HEADER_RULE: usize = 11;
const URL_PASSWORD_RULE: usize = 12;
const TWILIO_SK_RULE: usize = 22;
// Each fixed-shape rule owns one bit of the `u64` mask from `candidate_rules`.
const _: () = assert!(FIXED_RULE_COUNT <= 64);

/// Each rule compiles on first match of its mandatory literal prefilter so cold CLI runs pay zero
/// regex compilation cost when clean source files contain no credential-like markers.
static LAZY_RULES: [OnceLock<Regex>; PATTERNS.len()] = [const { OnceLock::new() }; PATTERNS.len()];

static FIXED_RULES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    (0..FIXED_RULE_COUNT)
        .map(|index| rule(index).clone())
        .collect()
});

/// Mandatory case-sensitive literal prefixes for fixed-shape rules (excluding rules 11, 12, and
/// 22, which have dedicated prefilters). Compiled into one Teddy SIMD `AhoCorasick` automaton so
/// every provider prefix is checked in a single pass.
const PREFILTER_NEEDLES: &[(&[u8], usize)] = &[
    (b"-----BEGIN ", 0),
    (b"AKIA", 1),
    (b"ASIA", 1),
    (b"ghp_", 2),
    (b"gho_", 2),
    (b"ghu_", 2),
    (b"ghs_", 2),
    (b"ghr_", 2),
    (b"github_pat_", 3),
    (b"glpat-", 4),
    (b"sk-", 5),
    (b"xox", 6),
    (b"AIza", 7),
    (b"npm_", 8),
    (b"k_live_", 9),
    (b"k_test_", 9),
    (b"eyJ", 10),
    (b"pypi-", 13),
    (b"hf_", 14),
    (b"SG.", 15),
    (b"hvs.", 16),
    (b"hvb.", 16),
    (b"hvr.", 16),
    (b"dop_v1_", 17),
    (b"doo_v1_", 17),
    (b"dor_v1_", 17),
    (b"shpat_", 18),
    (b"shpca_", 18),
    (b"shppa_", 18),
    (b"shpss_", 18),
    (b"PMAK-", 19),
    (b"hooks.slack.com/services/", 20),
    (b"/api/webhooks/", 21),
    (b"ya29.", 23),
    (b"whsec_", 24),
    (b"xapp-", 25),
    (b"ATATT", 26),
    (b"glsa_", 27),
    (b"glc_", 27),
    (b"lin_api_", 28),
    (b"lin_oauth_", 28),
    (b"dp.st.", 29),
    (b"dp.ct.", 29),
    (b"dp.sa.", 29),
    (b"dp.scim.", 29),
    (b"dp.audit.", 29),
    (b"dp.pt.", 29),
    (b"glagent-", 30),
    (b"glcbt-", 30),
    (b"gldt-", 30),
    (b"glffct-", 30),
    (b"glft-", 30),
    (b"glimt-", 30),
    (b"gloas-", 30),
    (b"glptt-", 30),
    (b"glrt-", 30),
    (b"glsoat-", 30),
    (b"AGE-SECRET-KEY-1", 31),
    (b"dckr_pat_", 32),
    (b"dckr_oat_", 32),
    (b"rubygems_", 33),
    (b"tskey-", 34),
    (b"gsk_", 35),
    (b"xai-", 36),
    (b"GOCSPX-", 37),
    (b"ntn_", 38),
    (b"figd_", 39),
    (b"sntrys_", 40),
    (b"sbp_", 41),
    (b"pplx-", 42),
    (b"dapi", 43),
    (b":AA", 44),
    (b"r8_", 45),
    (b"NRAK-", 46),
    (b"pscale_", 47),
    (b"EZAK", 48),
    (b"EZTK", 48),
    (b"sq0atp-", 49),
    (b"sq0csp-", 49),
    (b"pat-na", 50),
    (b"pat-eu", 50),
    (b"fm1_", 51),
    (b"fm2_", 51),
    (b"ops_eyJ", 52),
    (b"ABSK", 53),
    (b"tfp_", 54),
    (b"1//0", 55),
    (b"Private-Lines: ", 56),
    (b"sig=", 57),
];

/// Short markers that ordinary words end or start with, as `(rule, prefix, shortest tail)`: the
/// rule is compiled only when the marker starts a word and enough text follows it.
const GUARDED_PREFIXES: &[(usize, &[u8], usize)] = &[
    (5, b"sk-", 20),
    (10, b"eyJ", 26),
    (14, b"hf_", 20),
    (15, b"SG.", 66),
    (57, b"sig=", 40),
];

/// Reports the start and end of every span of a text to replace, in order.
type Scanner = fn(&str, &mut dyn FnMut(usize, usize));

/// The scanners that need no regex.
const SCANNERS: &[Scanner] = &[
    each_bare_bearer,
    each_yaml_block_secret,
    each_sensitive_assignment,
    each_declared_secret,
    each_directive_secret,
    each_quoted_key_value,
    each_markup_secret,
    each_header_secret,
    each_flag_secret,
    each_curl_password,
    each_client_password,
    each_expansion_default,
    each_operator_default,
    each_or_default,
    each_call_secret,
    each_named_value,
    each_sql_password,
    each_secure_string,
];

static PREFILTER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new(PREFILTER_NEEDLES.iter().map(|&(needle, _)| needle))
        .expect("fixed literal prefilter needles")
});

#[inline]
fn rule(index: usize) -> &'static Regex {
    LAZY_RULES[index].get_or_init(|| Regex::new(PATTERNS[index]).expect("a fixed pattern"))
}

/// Conservative union of the tail alphabets of provider rules 30 through 45.
fn has_token_tail(index: usize, bytes: &[u8]) -> bool {
    // Minimum bytes after each marker in PATTERNS[30..=45].
    const MIN_TAIL: [usize; 16] = [
        20, 50, 24, 48, 24, 40, 60, 24, 40, 40, 40, 40, 40, 32, 33, 37,
    ];
    bytes.get(..MIN_TAIL[index - 30]).is_some_and(|tail| {
        tail.iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-/=+".contains(b))
    })
}

/// Returns a bitmask of fixed-shape rules (`0..FIXED_RULE_COUNT`) whose mandatory literal marker
/// appears in `bytes`. If bit `i` is `0`, `PATTERNS[i]` is guaranteed not to match `bytes`.
fn candidate_rules(bytes: &[u8]) -> u64 {
    let mut mask = 0u64;
    for found in PREFILTER.find_overlapping_iter(bytes) {
        let index = PREFILTER_NEEDLES[found.pattern().as_usize()].1;
        let bit = 1u64 << index;
        if mask & bit != 0 {
            continue;
        }
        // Check the boundary and tail at the same occurrence. A standalone marker in
        // documentation and an unrelated embedded prefix must not trigger compilation.
        if (30..=45).contains(&index) {
            let start = found.start();
            // Telegram's marker follows digits inside the token, unlike the other prefixes.
            if index != 44 && start > 0 && scanners::is_ascii_word_u(bytes[start - 1]) {
                continue;
            }
            if !has_token_tail(index, &bytes[found.end()..]) {
                continue;
            }
        }
        mask |= bit;
    }
    for &(index, prefix, min_tail) in GUARDED_PREFIXES {
        let bit = 1u64 << index;
        if mask & bit != 0 && !may_match_word_prefix(bytes, prefix, min_tail) {
            mask &= !bit;
        }
    }
    if (mask & (1u64 << 6)) != 0 && !may_match_xox(bytes) {
        mask &= !(1u64 << 6);
    }
    if may_match_auth_header(bytes) {
        mask |= 1u64 << AUTH_HEADER_RULE;
    }
    if may_match_url_password(bytes) {
        mask |= 1u64 << URL_PASSWORD_RULE;
    }
    if may_match_twilio_sk(bytes) {
        mask |= 1u64 << TWILIO_SK_RULE;
    }
    mask
}

/// Collects `(start, end)` byte spans within `text` that built-in redaction rules would replace
/// with `[redacted]`. Used by [`crate::Config::redact`] to combine built-in rules, custom rules,
/// and exact-span `allow_redact` exclusions without unforgeable sentinel tricks.
pub(crate) fn collect_secret_spans(text: &str, spans: &mut Vec<(usize, usize)>) {
    let mut mask = candidate_rules(text.as_bytes());
    while mask != 0 {
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let compiled = rule(index);
        if REPLACEMENTS[index] == MARK {
            spans.extend(
                compiled
                    .find_iter(text)
                    .map(|found| (found.start(), found.end())),
            );
            continue;
        }
        // What the rule keeps: its first group and, if it has one, its second.
        for captures in compiled.captures_iter(text) {
            if let (Some(whole), Some(prefix)) = (captures.get(0), captures.get(1)) {
                let end = captures.get(2).map_or(whole.end(), |suffix| suffix.start());
                spans.push((prefix.end(), end));
            }
        }
    }
    for scan in SCANNERS {
        scan(text, &mut |start, end| spans.push((start, end)));
    }
}

/// The text with credential-like values replaced by `[redacted]`. Text without any is returned
/// as it is, and redacting twice changes nothing more.
pub fn secrets(text: &str) -> Cow<'_, str> {
    let mut current = Cow::Borrowed(text);
    let mut mask = candidate_rules(current.as_bytes());
    while mask != 0 {
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if let Cow::Owned(changed) = rule(index).replace_all(&current, REPLACEMENTS[index]) {
            current = Cow::Owned(changed);
        }
    }
    for scan in SCANNERS {
        if let Cow::Owned(changed) = replace_spans(&current, scan) {
            current = Cow::Owned(changed);
        }
    }
    current
}

/// The rules for credentials with a fixed shape, such as cloud and source-host tokens and private
/// keys, without the broad rule for a value assigned to a sensitive name. A caller that flags
/// lines for a person to look at uses these, as `password = ask()` is not a credential.
pub fn fixed_shapes() -> &'static [Regex] {
    &FIXED_RULES
}

#[cfg(test)]
mod tests {
    use super::{scanners::each_sensitive_assignment_inner, *};

    // These are shaped like real credentials and are not any person's.
    const AWS_ID: &str = "AKIAIOSFODNN7EXAMPLE";
    const GITHUB: &str = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
    const OPENAI: &str = "sk-proj-abcdefghijklmnopqrstuvwxyz012345";
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";

    #[test]
    fn authorization_prefilter_preserves_case_and_separator_matching() {
        let reference =
            Regex::new(r#"(?i-u:authorization)["']?[\x09-\x0A\x0C\x0D ]*[:=]"#).unwrap();
        for prefix in ["", "z", "zzZ", "λ", "authorizationX", "zz authorization"] {
            for key in [
                "AUTHORIZATION",
                "authoriZation",
                "authorisation",
                "authorization",
            ] {
                for suffix in [": v", "' = v", "\"\t: v", "x: v", " ", "\n= v"] {
                    let text = format!("{prefix}{key}{suffix}");
                    assert_eq!(
                        may_match_auth_header(text.as_bytes()),
                        reference.is_match(&text),
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn provider_tail_guard_matches_reference_and_skips_isolated_markers() {
        let reference = Regex::new(r"\A[A-Za-z0-9_.+/=-]{20}").unwrap();
        for len in [19, 20, 21] {
            let mut tail = vec![b'a'; len];
            for byte in 0..=127 {
                tail[18] = byte;
                assert_eq!(
                    has_token_tail(30, &tail),
                    reference.is_match(std::str::from_utf8(&tail).unwrap()),
                    "{tail:?}"
                );
            }
        }
        for &(marker, index) in PREFILTER_NEEDLES {
            if (30..=45).contains(&index) {
                let input = format!(
                    "{:?} {}",
                    std::str::from_utf8(marker).unwrap(),
                    "a".repeat(80)
                );
                assert_eq!(
                    candidate_rules(input.as_bytes()) & (1 << index),
                    0,
                    "{input}"
                );
            }
        }
        let mixed = format!("xai- maxai-{}", "a".repeat(60));
        assert_eq!(candidate_rules(mixed.as_bytes()) & (1 << 36), 0);
        for sample in [
            format!("glrt-{}", "._-a".repeat(5)),
            format!("sntrys_{}", "+/=_-".repeat(8)),
        ] {
            let input = format!("prefix 'glrt-' 'sntrys_' {sample}");
            assert_eq!(secrets(&input), "prefix 'glrt-' 'sntrys_' [redacted]");
        }
    }

    #[test]
    fn credential_shaped_values_are_replaced_and_their_surroundings_kept() {
        for secret in [
            AWS_ID,
            GITHUB,
            OPENAI,
            JWT,
            "xoxb-1234567890-abcdef",
            "glpat-abcdefghij0123456789",
            "pypi-AgEIcHlwaS5vcmcCJDAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NQ",
            "hf_abcdefghijklmnopqrstuvwxyz123456",
            "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
            "hvs.CAESIJ0123456789abcdefghijklmnop",
            "dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "shpat_0123456789abcdef0123456789abcdef",
            "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
            "https://hooks.slack.com/services/T01234567/B01234567/abcdefghijklmnopqrstuvwx",
            "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-",
            "SK0123456789abcdef0123456789abcdef",
        ] {
            let text = format!("before {secret} after");
            assert_eq!(secrets(&text), "before [redacted] after", "{secret}");
        }
        assert_eq!(
            secrets("curl -H 'Authorization: Bearer abc.def-123' https://x.test"),
            "curl -H 'Authorization: Bearer [redacted]' https://x.test"
        );
        assert_eq!(
            secrets("headers.insert(\"x-auth\", \"Bearer my_secret_token_123456\")"),
            "headers.insert(\"x-auth\", \"Bearer [redacted]\")"
        );
        assert_eq!(
            secrets("git clone https://user:hunter2@example.test/repo.git"),
            "git clone https://user:[redacted]@example.test/repo.git"
        );
        for benign in [
            "task-runner-configuration-name",
            "SG.short",
            "hf_short",
            "https://hooks.slack.com/services/example",
            "https://example.com/api/webhooks/123",
            "ASK0123456789abcdef0123456789abcdef",
            "the bearer responsibilities are documented here",
            "format!(\"Bearer {}\", token)",
            "Bearer <token>",
        ] {
            assert_eq!(secrets(benign), benign, "{benign}");
        }
    }

    #[test]
    fn values_assigned_to_a_sensitive_name_are_replaced_whatever_the_format() {
        let dump = "HOME=/Users/x\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG\nDB_PASSWORD='p w'\n\
                    {\"api_key\": \"abc123\", \"user\": \"me\"}\nGITHUB_TOKEN: abc\nsecret = \"x y\"\n\
                    SECRET_KEY = 'django-insecure-abc123xyz'\nSIGNING_KEY = \"my-signing-key\"\n\
                    JWT_SECRET_KEY = \"jwt-super-secret\"\nENCRYPTION_KEY = \"enc-key-value\"\n\
                    DB_PASS=supersecret\n\
                    DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==;EndpointSuffix=core.windows.net\n\
                    Server=myServer;Uid=sa;Pwd=SuperSecret123;Encrypt=true";
        assert_eq!(
            secrets(dump),
            "HOME=/Users/x\nAWS_SECRET_ACCESS_KEY=[redacted]\nDB_PASSWORD=[redacted]\n\
             {\"api_key\": [redacted], \"user\": \"me\"}\nGITHUB_TOKEN: [redacted]\nsecret = [redacted]\n\
             SECRET_KEY = [redacted]\nSIGNING_KEY = [redacted]\n\
             JWT_SECRET_KEY = [redacted]\nENCRYPTION_KEY = [redacted]\n\
             DB_PASS=[redacted]\n\
             DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=[redacted];EndpointSuffix=core.windows.net\n\
             Server=myServer;Uid=sa;Pwd=[redacted];Encrypt=true"
        );
    }

    #[test]
    fn ordinary_code_signatures_calls_types_and_prose_are_not_mangled() {
        for code in [
            "fn login(user: &str, password: &str) -> Session { Session::new() }",
            "let token = make_token(user, password);",
            "pub struct Auth { pub token: String, pub secret: AuthSecret, pub password: Option<String> }",
            "if password == expected && token != fallback { return Ok(()); }",
            "let token = req.token;\nlet secret = env::var(\"SECRET\");\nAPI_KEY=$MY_KEY\nlet pwd = current_dir;\nlet pwd = std::env::current_dir();",
            "/// Whether a path is likely to hold a credential: key and secret folders, files and extensions.",
            "def verify(password: str, token: bytes) -> bool: return True",
            "interface Creds { token: string; password: string; secret: boolean; }",
        ] {
            assert_eq!(secrets(code), code, "mangled ordinary code: {code}");
        }
    }

    #[test]
    fn a_private_key_is_replaced_whole_even_when_the_output_was_cut_off() {
        let whole = "x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\nBBBB\n-----END OPENSSH PRIVATE KEY-----\ny";
        assert_eq!(secrets(whole), "x\n[redacted]\ny");
        let cut = "x\n-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB";
        assert_eq!(secrets(cut), "x\n[redacted]");
    }

    #[test]
    fn ordinary_output_is_untouched() {
        for text in [
            "max_tokens: 4096\ninput_tokens=12 output_tokens=3",
            "commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            "the password field is required",
            "token count: 3, secretary: Ann",
            "see https://example.test/path?x=1 and sk-short",
            "ls: src: No such file\nPASS tests/a.rs",
            "fn main() { let key = 1; }",
            "",
        ] {
            assert!(matches!(secrets(text), Cow::Borrowed(_)), "{text}");
        }
    }

    #[test]
    fn redacting_twice_changes_nothing_more() {
        let text = format!("TOKEN={GITHUB} and {AWS_ID} Authorization: Bearer zzz");
        let once = secrets(&text).into_owned();
        assert_eq!(secrets(&once), once);
        assert!(!once.contains(GITHUB) && !once.contains(AWS_ID) && !once.contains("zzz"));
    }

    #[test]
    fn large_and_multibyte_text_is_handled() {
        let long = format!("{} {GITHUB} {}", "é".repeat(10_000), "漢".repeat(10_000));
        let redacted = secrets(&long);
        assert!(!redacted.contains(GITHUB) && redacted.contains(MARK));
        assert_eq!(redacted.chars().filter(|c| *c == 'é').count(), 10_000);
        let name = "task-runner-configuration-name";
        assert_eq!(secrets(name), name);
    }

    #[test]
    fn sensitive_assignment_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(PATTERNS[PATTERNS.len() - 1]).expect("reference regex");
        let prefixes = [
            "",
            "my_",
            "AWS_",
            "db.prod-",
            "a1_b2.c3-",
            "_",
            "x-",
            "foo__bar_",
            "max_",
            "user",
            "é_",
            "123.",
            "db",
            "stripe",
            "x9",
            "keyStore",
            "AB",
        ];
        let stems = [
            "secret",
            "SECRET",
            "token",
            "tokens",
            "password",
            "passwd",
            "passphrase",
            "api_key",
            "api-key",
            "APIKEY",
            "access_key",
            "access-key",
            "accesskey",
            "private_key",
            "private-key",
            "privatekey",
            "secret_key",
            "signing_key",
            "encryption_key",
            "account_key",
            "AccountKey",
            "pwd",
            "db_pass",
            "smtp_pass",
            "SmtpPass",
            "email-pass",
            "EmailPass",
            "MAIL_PASS",
            "RedisPass",
            "render_pass",
            "ssh_pass",
            "BecomePass",
            "SudoPass",
            "credential",
            "credentials",
            "key",
            "other",
            "Password",
            "ApiKey",
            "Api_Key",
            "Token",
            "tOKEN",
            "PrivateKey",
            "Secret_key_base",
            "secret-key-base",
            "Credentials",
            "Pwd",
            "Key",
        ];
        let quotes = ["", "\"", "'", "\\\"", "\\"];
        let seps = ["=", ":", " = ", ": ", "\t=\t", "\n=", " "];
        let values = [
            "abc123",
            "\"quoted val\"",
            "'single val'",
            "\"unterminated\nnext=1",
            "'unterminated",
            "\"\"",
            "''",
            "val\"rest",
            "val\u{a0}after",
            "a=b",
            "",
            "  leading",
            "\"\"\"t1\nt2\"\"\"",
            "'''t3'",
            "b'v3'",
            "Rb\"v4\"",
            "u8\"v5",
            "zz\"v6\"",
            "$@\"v7\"",
            "#\"v8\"#",
            "r#\"v\"9\"#",
            "br##\"v\"#10\"##",
            "r#\"v11\"",
            "\"v\\\"12\"",
            "'v\\'13",
            "\"v14\\\"",
            "'v''15'",
            "\"v\"\"16\nx",
            "\"v\"\"\\\"17\n",
            "\"\\é\"",
            "\\\"v18\\\"",
            "\\'v19",
            "`v 20`",
            "\"c1\" + 'c2'",
            "\"c3\"\n+ r#\"c4\"# +b\"c5\"",
            "\"c6\" + bare",
            "`v21\n",
            "`v\\`22\nx`",
            "\\",
        ];
        let mut seed = 0x5eed_cafe_1234_5678u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize
        };
        for _ in 0..20_000 {
            let mut input = String::new();
            let count = 1 + (next() % 3);
            for i in 0..count {
                if i > 0 {
                    input.push(if next() % 2 == 0 { '\n' } else { ' ' });
                }
                input.push_str(prefixes[next() % prefixes.len()]);
                input.push_str(stems[next() % stems.len()]);
                input.push_str(quotes[next() % quotes.len()]);
                input.push_str(seps[next() % seps.len()]);
                input.push_str(values[next() % values.len()]);
            }
            let expected = reference.replace_all(&input, MARK_KEEP_1);
            let mut out: Option<String> = None;
            let mut copied = 0usize;
            each_sensitive_assignment_inner(&input, false, |val_start, val_end| {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[copied..val_start]);
                buf.push_str(MARK);
                copied = val_end;
            });
            let actual = match out {
                Some(mut buf) => {
                    buf.push_str(&input[copied..]);
                    Cow::Owned(buf)
                }
                None => Cow::Borrowed(input.as_str()),
            };
            assert_eq!(actual, expected, "mismatch on {input:?}");
        }
    }

    #[test]
    fn prefilter_matches_direct_fixed_shape_rules_and_keeps_code_between_keys() {
        let two_keys = "a\n-----BEGIN RSA PRIVATE KEY-----\nK1\n-----END RSA PRIVATE KEY-----\n\
                        fn keep_me() {}\n\
                        -----BEGIN EC PRIVATE KEY-----\nK2\n-----END EC PRIVATE KEY-----\nb";
        assert_eq!(
            secrets(two_keys),
            "a\n[redacted]\nfn keep_me() {}\n[redacted]\nb"
        );
        let long = "0123456789abcdefghijABCDEFGHIJ".repeat(8);
        let samples = [
            "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----",
            "ASIAIOSFODNN7EXAMPLE",
            "gho_0123456789abcdefghijABCDEFGHIJ012345",
            "github_pat_0123456789abcdefghijAB",
            "glpat-abcdefghij0123456789",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "xoxp-1234567890-abcdef",
            "AIzaSyA0123456789abcdefghijklmnopqrstuv",
            "npm_0123456789abcdefghijABCDEFGHIJ012345",
            "rk_test_0123456789abcdefghij",
            JWT,
            "Authorization: Basic dXNlcjpwYXNz",
            "postgres://alice:s3cr3t@db.internal:5432/app",
            "pypi-AgEIcHlwaS5vcmcCJDAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NQ",
            "hf_0123456789abcdefghij",
            "SG.0123456789abcdefghijkl.0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
            "hvb.0123456789abcdefghij",
            "dor_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "shpss_0123456789abcdef0123456789abcdef",
            "PMAK-0123456789abcdef01234567-0123456789abcdef0123456789abcdef01",
            "https://hooks.slack.com/services/T12345678/B12345678/abcdefghijklmnopqrstuv",
            "https://canary.discord.com/api/webhooks/123456789012345678/0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-",
            "SK0123456789abcdef0123456789abcdef",
            "ya29.a0AfH6SMBx0123456789abcdefghijklmnop",
            "whsec_0123456789abcdefghijklmnopqrstuv",
            "xapp-1-A0123456789-0123456789012-abcdefghijklmnopqrstuvwxyz0123456789",
            "ATATT3xFfGF0abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP=ABCD1234",
            "glsa_abcdefghijklmnopqrstuvwxyz012345_abcd1234",
            "lin_api_abcdefghijklmnopqrstuvwxyz0123456789ABCD",
            "dp.st.dev.0123456789abcdefghijklmnopqrstuvwxyzABCD",
            // Made-up values in two pieces, so that secret scanners do not take this file for a leak.
            concat!("glrt-", "abcdefghij0123456789"),
            concat!(
                "AGE-SECRET-KEY-",
                "1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHC"
            ),
            concat!("dckr_", "pat_0123456789abcdefghijABCDEFG"),
            concat!(
                "rubygems_",
                "0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            concat!(
                "tskey-",
                "auth-kABCDEF1CNTRL-0123456789abcdefghijABCDEFGHIJ01"
            ),
            concat!(
                "gsk_",
                "0123456789abcdefghijABCDEFGHIJ0123456789abcdefghijAB"
            ),
            concat!(
                "xai-",
                "0123456789abcdefghijABCDEFGHIJ0123456789abcdefghijABCDEFGHIJ0123456789abcdefghij"
            ),
            concat!("GOCSPX-", "0123456789abcdefghijABCDEFGH"),
            concat!("ntn_", "0123456789abcdefghijABCDEFGHIJ0123456789abcdef"),
            concat!("figd_", "0123456789abcdefghijABCDEFGHIJ0123456789"),
            concat!("sntrys_", "0123456789abcdefghijABCDEFGHIJ0123456789"),
            concat!("sbp_", "0123456789abcdef0123456789abcdef01234567"),
            concat!("pplx-", "0123456789abcdefghijABCDEFGHIJ0123456789abcdefgh"),
            concat!("dapi", "0123456789abcdef0123456789abcdef"),
            concat!("123456789:", "AA0123456789abcdefghijABCDEFGHIJ012"),
            concat!("r8_", "0123456789abcdefghijABCDEFGHIJ0123456"),
            concat!("NRAK-", "0123456789ABCDEFGHIJKLMNOPQ"),
            concat!("pscale_", "tkn_0123456789abcdefghijABCDEFGHIJ0123456789"),
            concat!(
                "EZAK",
                "0123456789abcdefghijABCDEFGHIJ0123456789abcdefghijABCD"
            ),
            concat!("sq0csp-", "0123456789abcdefghijABCDEFGHIJ0123456789abc"),
            concat!("pat-na1-", "01234567-89ab-cdef-0123-456789abcdef"),
            &format!("fm2_{long}"),
            &format!("ops_eyJ{long}"),
            &format!("ABSK{long}"),
            &format!("tfp_{long}"),
            &format!("1//0{long}"),
            "Private-Lines: 1\nAAAA\nPrivate-MAC: 00",
            "?sig=0123456789abcdefghijABCDEFGHIJ0123456789abc%3D",
        ];
        assert_eq!(samples.len(), FIXED_RULE_COUNT);
        for (rule_index, sample) in samples.iter().enumerate() {
            let input = format!("prefix {sample} suffix");
            let mask = candidate_rules(input.as_bytes());
            assert_ne!(
                mask & (1u64 << rule_index),
                0,
                "prefilter missed rule {rule_index} on {sample}"
            );
            let mut direct = Cow::Borrowed(input.as_str());
            for (i, regex) in fixed_shapes().iter().enumerate() {
                if let Cow::Owned(changed) = regex.replace_all(&direct, REPLACEMENTS[i]) {
                    direct = Cow::Owned(changed);
                }
            }
            assert_eq!(secrets(&input), direct, "mismatch on rule {rule_index}");
        }
    }

    /// The pieces random inputs for the quoted-key and markup scanners are built from.
    fn random_key_inputs(seed: u64, pieces: &[&[&str]], count: usize) -> Vec<String> {
        let mut seed = seed;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize
        };
        (0..count)
            .map(|_| {
                let mut input = String::new();
                for _ in 0..1 + next() % 3 {
                    for choices in pieces {
                        input.push_str(choices[next() % choices.len()]);
                    }
                }
                input
            })
            .collect()
    }

    /// Checks that `scan` reports the value of every match of `reference` that `counts`, given the
    /// text before the value, the value and the text after it.
    fn assert_scanner_matches(
        reference: &Regex,
        inputs: &[String],
        counts: impl Fn(&str, &str, &str) -> bool,
        scan: impl Fn(&str, &mut dyn FnMut(usize, usize)),
    ) {
        for input in inputs {
            let expected: Vec<(usize, usize)> = reference
                .captures_iter(input)
                .map(|found| {
                    let value = found.iter().skip(1).flatten().next().expect("value");
                    (value.start(), value.end())
                })
                .filter(|&(start, end)| counts(&input[..start], &input[start..end], &input[end..]))
                .collect();
            let mut actual = Vec::new();
            scan(input, &mut |start, end| actual.push((start, end)));
            assert_eq!(actual, expected, "mismatch on {input:?}");
        }
    }

    /// `KEY` from the last pattern, the sensitive key shared by every assignment-style scanner.
    fn key_pattern() -> String {
        let assignment = PATTERNS[PATTERNS.len() - 1];
        let start = "((?:".len();
        let end = assignment
            .find(r#"(?:\\?["'])?\s*[=:]"#)
            .expect("key ends before the separator");
        format!("(?:{}", &assignment[start..end])
    }

    #[test]
    fn quoted_key_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r#"["'][A-Za-z0-9_.-]*{}["'](?:\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))|\s+(?i-u:value)=)\s*((?:{literal})(?:\s*\+\s*(?:{literal}))*)"#,
            key_pattern(),
            literal = string_literal!()
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0x0dd_ba11,
            &[
                &["", "x(", "ENV[", "os.environ[", " ", "\"", "a\"", "'b"],
                &["\"", "'", ""],
                &["", "DB_", "javax.ssl.key", "my-", "x", "_", "é"],
                &[
                    "PASSWORD", "Password", "token", "apiKey", "Secret", "name", "pwd", "KEY",
                ],
                &["\"", "'", "", "x\""],
                &["", " ", "\n"],
                &[
                    ",", "=>", "]", "] =", "]||=", "] :=", "=", ":", "];", "value=", " Value=",
                ],
                &["", " ", "\t"],
                &[
                    "\"v1\"",
                    "'v2'",
                    "\"\"",
                    "\"open\nline",
                    "bare",
                    "'it''s'",
                    "\"a\", \"b\"",
                    "\"\"\"t1\nt2\"\"\"",
                    "'''t3'",
                    "b'v3'",
                    "Rb\"v4\"",
                    "u8\"v5",
                    "zz\"v6\"",
                    "$@\"v7\"",
                    "#\"v8\"#",
                    "r#\"v\"9\"#",
                    "br##\"v\"#10\"##",
                    "r#\"v11\"",
                    "\"v\\\"12\"",
                    "'v\\'13",
                    "\"v14\\\"",
                    "'v''15'",
                    "\"v\"\"16\nx",
                    "\"v\"\"\\\"17\n",
                    "\"\\é\"",
                    "\\\"v18\\\"",
                    "\\'v19",
                    "`v 20`",
                    "\"c1\" + 'c2'",
                    "\"c3\"\n+ r#\"c4\"# +b\"c5\"",
                    "\"c6\" + bare",
                    "`v21\n",
                    "\\",
                ],
                &["", ")", ";", ",\n", " :"],
            ],
            20_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, after| {
                !matches!(value, "\"\"" | "''")
                    && !after.trim_start_matches([' ', '\t']).starts_with(':')
            },
            |text, each| {
                each_quoted_key_value(text, each);
            },
        );
    }

    #[test]
    fn markup_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r"<[A-Za-z0-9_.-]*{}>(?:(<!\[CDATA\[(?s:.*?)(?:\]\]>|\z))|([^<\n]+)</)",
            key_pattern()
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0xfeed_f00d,
            &[
                &["", "<", "<<", "x", "\n", "</"],
                &["<", "", "< "],
                &["", "db.", "client", "ns-", "my_", "x"],
                &[
                    "password", "Password", "Secret", "token", "name", "apiKey", "KEY",
                ],
                &[">", "", " >", ">>"],
                &[
                    "v1",
                    "",
                    "a b",
                    "${env.PW}",
                    "x>y",
                    "line\nnext",
                    "<![CDATA[a<b\nc]]>",
                    "<![CDATA[]]>",
                    "<![CDATA[open",
                ],
                &["</password>", "</", "<", "<x/>", "", "</>"],
            ],
            20_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, _| value != "<![CDATA[]]>",
            |text, each| {
                each_markup_secret(text, each);
            },
        );
    }

    /// The text between the first and the last quote.
    fn between_quotes(literal: &str) -> &str {
        let quotes = ['"', '\''];
        let start = literal.find(quotes).expect("opening quote") + 1;
        let end = literal.rfind(quotes).expect("closing quote");
        literal.get(start..end).unwrap_or_default()
    }

    fn generated(value: &str, shortest: usize) -> bool {
        value.len() >= shortest
            && value.starts_with(|c: char| c.is_ascii_alphanumeric())
            && value.contains(|c: char| c.is_ascii_digit())
            && value.contains(|c: char| c.is_ascii_alphabetic())
    }

    #[test]
    fn named_element_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r#"(?:<[A-Za-z0-9_.-]*{key}|["'][A-Za-z0-9_.-]*{key}["']|>[A-Za-z0-9_.-]*{key}</key>\s*<string)>([^<\n]+)</"#,
            key = key_pattern(),
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0x9e37_79b9,
            &[
                &["<a name=\"", "<a x='", "<key>", "<", "\"", " "],
                &["", "db.", "_", "é"],
                &["password", "ApiKey", "TOKEN_PROD", "name"],
                &[
                    "\"",
                    "'",
                    "</key>\n <string",
                    "</key><string",
                    "</key>x<string",
                    "",
                ],
                &[">", ">", " >"],
                &["hunter2-raw", "Your password 1", "v", ""],
                &["</a>", "</string>", "\n", "<b/>"],
            ],
            30_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |before, value, _| {
                let tag = before.rfind('<').map_or("\"", |at| &before[at..]);
                let is_key_tag = !tag.contains([' ', '"', '\'']) && tag != "<string>";
                is_key_tag || (generated(value, 8) && !value.contains(char::is_whitespace))
            },
            |text, each| each_markup_secret(text, each),
        );
    }

    #[test]
    fn default_scanners_match_reference_regexes_on_random_inputs() {
        let key = key_pattern();
        let literal = r#"(?:"(?:\\[^\n]|""|[^"\\\n])*"|"[^"\n]*"|'(?:\\[^\n]|''|[^'\\\n])*'|'[^'\n]*'|"""(?s:.*?)(?:"""|\z)|'''(?s:.*?)(?:'''|\z))"#;
        let expansion = Regex::new(&format!(
            r#"\$\{{[A-Za-z0-9_.-]*{key}:(?:([-=])?([^\s"'`${{}}<]+))\}}"#
        ))
        .expect("reference regex");
        let operator = Regex::new(&format!(
            r#"{key}["']?[)\]]?[ \t]*(?:\|\||\?[?:])\s*({literal})"#
        ))
        .expect("reference regex");
        let or = Regex::new(&format!(r#"{key}["']?[)\]]?[ \t]* or [ \t]*({literal})"#))
            .expect("reference regex");
        let inputs = random_key_inputs(
            0xdefa_0175,
            &[
                &["${", "$", "env.", "get(\"", "env['", "\n", "é"],
                &["", "DB_", "_", "x"],
                &["PASSWORD", "apiKey", "token_2", "name"],
                &["", "", ")", "\")", "']", "\"", " "],
                &[
                    ":-", ":=", ":", ":?", "||", " || ", " ??\n", " ?: ", " or ", "or", "|", "||=",
                ],
                &[
                    "hunter2",
                    "0:8",
                    "\"hunter2-raw\"",
                    "'a1b2c3d4'",
                    "\"none\"",
                    "\"\"",
                    "'open1234",
                    "$X",
                    "",
                    ">8",
                    "\"a1''b2c3d\\\"4\"",
                ],
                &["}", "}", "", " ", "\n"],
            ],
            40_000,
        );
        for input in &inputs {
            let expected: Vec<_> = expansion
                .captures_iter(input)
                .filter_map(|found| {
                    let value = found.get(2)?;
                    let text = value.as_str();
                    let is_value = text.starts_with(|c: char| c.is_ascii_alphanumeric())
                        && !text.chars().all(|c| c.is_ascii_digit() || c == ':');
                    (found.get(1).is_some() || is_value).then(|| (value.start(), value.end()))
                })
                .collect();
            let mut actual = Vec::new();
            each_expansion_default(input, &mut |start, end| actual.push((start, end)));
            assert_eq!(actual, expected, "mismatch on {input:?}");
        }
        let counts = |_: &str, value: &str, _: &str| generated(between_quotes(value), 8);
        assert_scanner_matches(&operator, &inputs, counts, |text, each| {
            each_operator_default(text, each);
        });
        assert_scanner_matches(&or, &inputs, counts, |text, each| {
            each_or_default(text, each)
        });
    }

    #[test]
    fn call_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r#"{}[({{]((?:{literal})(?:\s*\+\s*(?:{literal}))*)"#,
            key_pattern(),
            literal = string_literal!()
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0xca11_ab1e,
            &[
                &["x.", "", "std::string ", "get_", "é"],
                &["", "set", "_", "my-"],
                &["Password", "token", "API_KEY", "tokens"],
                &["(", "{", "(", " (", "(("],
                &[
                    "\"hunter2-raw\"",
                    "'a1b2c3d4'",
                    "\"Your token\"",
                    "\"\"",
                    "x",
                    "\"a1b2\" + 'c3d4'",
                    "'open",
                ],
                &[")", "}", ", 1)", "\n"],
            ],
            30_000,
        );
        assert_scanner_matches(
            &reference,
            // A prefixed literal is not taken for an argument, so it is not in the inputs.
            &inputs,
            |_, value, _| generated(between_quotes(value), 8),
            |text, each| each_call_secret(text, each),
        );
    }

    #[test]
    fn named_value_scanner_matches_reference_regex_on_random_inputs() {
        let quoted = r#""(?:\\[^\n]|""|[^"\\\n])*"|"[^"\n]*"|'(?:\\[^\n]|''|[^'\\\n])*'|'[^'\n]*'"#;
        let reference = Regex::new(&format!(
            r#"(?i-u:\bname|\bkey)["']?[ \t]*:[ \t]*["']?[A-Za-z0-9_.-]*{}["']?(?:\s*,\s*|\s+)(?:["'](?i-u:value)["'][ \t]*:[ \t]*({quoted})|(?i-u:value)[ \t]*:[ \t]*(?:({quoted})|([^\s"'$<{{\[&*|>#!`]\S*(?:[ \t]+[^\s#]\S*)*)))"#,
            key_pattern(),
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0x7a3e_d0a1,
            &[
                &["- ", "{\"", "", "'", "x", "é"],
                &["name", "Key", "key", "id"],
                &[":", ": ", "\": \"", "':'", " :"],
                &["", "DB_", "_"],
                &["PASSWORD", "ApiKey", "host"],
                &["\n  ", "\", \"", "',\n'", ",", "\"\r\n", ""],
                &["value", "Value", "valueFrom", "\"value"],
                &[": ", "\": ", "\":", ":", " "],
                &[
                    "hunter2",
                    "hun ter2 # note",
                    "\"hunter2\"",
                    "'hun''ter2'",
                    "\"open",
                    "$(X)",
                    "a#b #",
                    "\"\"",
                    "{{ x }}",
                    "é1 é",
                ],
                &["\n", "}", "\r\n", "", " "],
            ],
            60_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, _| !matches!(value, "\"\"" | "''"),
            |text, each| each_named_value(text, each),
        );
    }

    #[test]
    fn sql_scanner_matches_reference_regex_on_random_inputs() {
        let single =
            r"'(?:\\[^\n]|[^\s'$%:{?<@\\])(?:\\[^\n]|''|[^'\\\n])*'|'[^\s'$%:{?<@][^'\n]*'";
        let double = r#""[A-Za-z0-9](?:\\[^\n]|""|[^"\\\n])*"|"[A-Za-z0-9][^"\n]*""#;
        let reference = Regex::new(&format!(
            r"(?:^|[ \t\n])(?:(?i-u:identified)(?:[ \t]+\S+){{0,2}}?[ \t]+(?i-u:by)[ \t]+({single}|{double})|(?:PASSWORD|(?i-u:(?:with|encrypted|login)[ \t]+password))[ \t]+({single}))",
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0x0051_1bad,
            &[
                &["ALTER USER bob ", "x\n", "", " ", "é "],
                &[
                    "IDENTIFIED ",
                    "identified\t",
                    "WITH ",
                    "encrypted ",
                    "the ",
                    "xwith ",
                    "",
                ],
                &["with p ", "a b c ", "", ""],
                &["BY", "by", "PASSWORD", "password", "Password"],
                &[" ", "  ", "\n", ""],
                &[
                    "'hunter2'",
                    "'hun''ter2'",
                    "'%s'",
                    "''",
                    "' x'",
                    "'open",
                    "'{pw}'",
                    "\"hunter2\"",
                    "\"+pw+\"",
                    "\"h\"\"2\"",
                    "\"open",
                ],
                // One statement on a line: the words before `BY` may not hold another one.
                &[";\n", "\n", " \n"],
            ],
            40_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, _, _| true,
            |text, each| each_sql_password(text, each),
        );
    }

    #[test]
    fn secure_string_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(
            r#"ConvertTo-SecureString(?:[ \t]+-[A-Za-z]+){0,4}[ \t]+("[^"\n]*"|'[^'\n]*')"#,
        )
        .expect("reference regex");
        let flags = &[
            "",
            " ",
            " -String",
            " -AsPlainText",
            " -Force",
            " -",
            "\t-a-b",
        ];
        let inputs = random_key_inputs(
            0x5ec0_4e57,
            &[
                &["$x = ", "", "é"],
                &["ConvertTo-SecureString", "ConvertTo-SecureStrings"],
                flags,
                flags,
                flags,
                flags,
                flags,
                &[" ", "", "\n", "\t"],
                &["\"hunter2\"", "'a b'", "\"\"", "\"$pw\"", "\"open", "$pw"],
                &["", " -Force", "\n"],
            ],
            40_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, _| !matches!(value.as_bytes()[1], b'$' | b'"' | b'\''),
            |text, each| each_secure_string(text, each),
        );
    }

    #[test]
    fn declaration_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r#"{}(?:[ \t]*(?:=>|===?|!==?)|(?:\??[ \t]*:[ \t]*[A-Za-z&*\[?][A-Za-z0-9_&'.?*|<>\[\]: \t]*|[ \t]+(?i-u:string)[ \t]*|\[[A-Za-z0-9_]*\][ \t]*)=)[ \t]*((?:{literal})(?:\s*\+\s*(?:{literal}))*)"#,
            key_pattern(),
            literal = string_literal!()
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0xdec1_a7ed,
            &[
                &["", "let ", "x, ", "a: ", "\n", "é", "Kind::", "_"],
                &["", "DB_", "my-", "x", "db."],
                &["PASSWORD", "Password", "token", "apiKey", "name", "tokens"],
                &[
                    "", " ", "?", "[]", "[8]", "[N", " string", "\tString", "string",
                ],
                &[
                    "",
                    ": str",
                    ":&'static str",
                    ": a::B<c>",
                    ":",
                    ": ",
                    ":: x",
                    ": 8",
                    ": a, b",
                    ": [redacted]",
                    ":?u",
                    ": x\n",
                    ": é",
                ],
                &["", " ", "\t"],
                &[
                    "=", "=", "==", "===", "!=", "!==", "=>", ":=", "<=", "====", "!=>",
                ],
                &["", " ", "\n"],
                &[
                    "\"hunter2-raw\"",
                    "'a1b2c3d4'",
                    "\"\"",
                    "'x'",
                    "\"ab\"",
                    "\"open\n",
                    "bare",
                    "r#\"v1234567\"#",
                    "\"a1\" + 'b234567'",
                    "'''t1\nt2345'''",
                    "\"token\"",
                ],
                &["", ";", "\n", " "],
            ],
            40_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |before, value, _| {
                let before = before.trim_end_matches([' ', '\t']);
                if ["=>", "==", "!="].iter().any(|end| before.ends_with(end)) {
                    generated(between_quotes(value), 8)
                } else {
                    between_quotes(value).len() >= 2
                }
            },
            |text, each| scanners::each_declared_secret_inner(text, false, each),
        );
    }

    #[test]
    fn directive_scanner_matches_reference_regex_on_random_inputs() {
        let name = format!("[A-Za-z0-9_.-]*{}", key_pattern());
        let literal = string_literal!();
        let reference = Regex::new(&format!(
            r##"(?m)^[ \t]*(?:#[ \t]*define[ \t]+{name}[ \t]+({literal})|(?:ENV|setx|setenv)[ \t]+{name}[ \t]+(?:({literal})|([^ \t\r\n\x0C"'`$<{{\[][^ \t\r\n\x0C"'`]*)[ \t]*\r?$))"##,
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0xd0c4_e4f1,
            &[
                &["", " ", "\t", "x", "\n"],
                &[
                    "#define", "# define", "ENV", "setx", "setenv", "env", "#undef", "ENVX",
                ],
                &[" ", "", "\t "],
                &["", "DB_", "x", "é"],
                &["PASSWORD", "apiKey", "TOKEN", "NAME"],
                &[" ", "  ", "", "=", "\n"],
                &[
                    "hunter2",
                    "\"hun ter2\"",
                    "'a'",
                    "\"\"",
                    "$PW",
                    "{x",
                    "[redacted]:",
                    "\"open",
                    "a\"b",
                    "é1",
                    "two words",
                    "'''t1\nt2'''",
                    "",
                ],
                &["", " ", " // x", "\r"],
                &["\n", "\n", "", " "],
            ],
            40_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, _| !value.starts_with(['"', '\'']) || between_quotes(value).len() >= 2,
            |text, each| each_directive_secret(text, each),
        );
    }

    #[test]
    fn client_scanner_matches_reference_regex_on_random_inputs() {
        let gap = r"(?:(?:[^\n;|&]|[\\`^]\r?\n)*?(?:[ \t]|[\\`^]\r?\n))??";
        let end = r#"(?i-u:\.exe)?["']?[ \t]"#;
        let value = r#"('[^'\n$<{][^'\n]*'|"[^"\n$<{][^"\n]*"|[^ \t\r\n\x0C"'`;|&)\\$<{][^ \t\r\n\x0C"'`;|&)\\]*)"#;
        let reference = Regex::new(&format!(
            r"(?:^|[^A-Za-z0-9_.-])(?:(?i-u:mysql(?:dump|admin)?|mariadb(?:-dump|-admin)?){end}{gap}-p{value}|(?i-u:redis-cli){end}{gap}-a[ \t]+{value}|(?i-u:mongo(?:sh|dump|restore)?|(?:docker|podman)(?:\.exe)? login){end}{gap}-p[ \t]+{value}|(?i-u:sqlcmd){end}{gap}-P[ \t]+{value}|(?i-u:sshpass){end}[ \t]*-p[ \t]*{value})",
        ))
        .expect("reference regex");
        let inputs = random_key_inputs(
            0xc11e_4775,
            &[
                &["", "/usr/bin/", "x", "my-", "(", "\n", "é", " "],
                &[
                    "mysql",
                    "mysqldump",
                    "mariadb-dump",
                    "mariadb",
                    "sshpass",
                    "redis-cli",
                    "mongosh",
                    "mongo",
                    "docker login",
                    "sqlcmd",
                    "psql",
                    "MySQL",
                    "docker.exe login",
                ],
                &["", "", ".exe", ".EXE\"", "'", ".ex"],
                &[" ", " ", "\t", "", "x "],
                &[
                    "", "", "-u root ", "-h a\\\n", "x\\\r\n ", "x`\n ", "^\r\n", "a; ", "b | ",
                    "-p ", "-a ", "x\n",
                ],
                &["-p", "-a", "-p ", "-a ", "--p", "-P", "-P "],
                &[
                    "hunter2",
                    "'hun ter2'",
                    "\"a\"",
                    "\"\"",
                    "$PW",
                    "\"$PW\"",
                    "<pw>",
                    "3306:3306",
                    "PASSWORD",
                    "ab1${X}",
                    "a1b2c3)",
                    "'open",
                    "é12345a",
                ],
                &["", " ", "\n", ";"],
            ],
            40_000,
        );
        assert_scanner_matches(
            &reference,
            &inputs,
            |_, value, _| {
                value.starts_with(['"', '\''])
                    || (generated(value, 6) && !value.contains(['$', '<', '>', '{', '}', '(']))
            },
            |text, each| each_client_password(text, each),
        );
    }

    #[test]
    fn secrets_in_calls_subscripts_markup_and_camel_case_names_are_replaced() {
        let leaks = [
            ("String dbPassword = \"hunter2-one\";", "hunter2-one"),
            ("const apiToken = \"hunter2-two\";", "hunter2-two"),
            (
                "static final String clientSecret = \"hunter2-three\";",
                "hunter2-three",
            ),
            ("var stripeApiKey = 'hunter2-four';", "hunter2-four"),
            ("{\"adminPassword\": \"hunter2-five\"}", "hunter2-five"),
            ("githubToken: \"hunter2-six\"", "hunter2-six"),
            ("define('DB_PASSWORD', 'hunter2-seven');", "hunter2-seven"),
            (
                "os.environ[\"API_KEY\"] = \"hunter2-eight\"",
                "hunter2-eight",
            ),
            ("config.set(\"password\", \"hunter2-nine\")", "hunter2-nine"),
            ("<password>hunter2-ten</password>", "hunter2-ten"),
            (
                "setenv(\"DB_PASS\", \"hunter2-eleven\", 1);",
                "hunter2-eleven",
            ),
            (
                "System.setProperty(\"javax.net.ssl.keyStorePassword\", \"hunter2-twelve\");",
                "hunter2-twelve",
            ),
            ("secret_key_base = \"hunter2-thirteen\"", "hunter2-thirteen"),
            (
                "ENV['SECRET_TOKEN'] ||= 'hunter2-fourteen'",
                "hunter2-fourteen",
            ),
            ("password := \"hunter2-fifteen\"", "hunter2-fifteen"),
            (
                "let api_token = String::from(\"hunter2-sixteen\");",
                "hunter2-sixteen",
            ),
            (
                "$config = ['password' => 'hunter2-seventeen'];",
                "hunter2-seventeen",
            ),
            (
                "<clientSecret>hunter2-eighteen</clientSecret>",
                "hunter2-eighteen",
            ),
            ("token ||= \"hunter2-nineteen\"", "hunter2-nineteen"),
            (
                "key = AIzaSyA1234567890abcdefghijklmnopqrstuvw",
                "AIzaSyA1234567890",
            ),
        ];
        for (line, secret) in leaks {
            let redacted = secrets(line);
            assert!(!redacted.contains(secret), "{line} -> {redacted}");
            assert!(redacted.contains(MARK), "{line} -> {redacted}");
            let mut spans = Vec::new();
            collect_secret_spans(line, &mut spans);
            assert!(
                spans
                    .iter()
                    .any(|&(start, end)| line[start..end].contains(secret)),
                "{line}: {spans:?}"
            );
        }
    }

    #[test]
    fn code_that_only_names_a_secret_stays_readable() {
        let code = [
            "let password = env::var(\"DB_PASSWORD\")?;",
            "token := os.Getenv(\"TOKEN\")",
            "token := claims.Token",
            "token ||= fetch_token",
            "const apiToken = await getToken();",
            "this.accessToken = accessToken;",
            "authToken: string;",
            "maxTokens: 4096,",
            "getenv(\"PASSWORD\", fallback)",
            "<password/>",
            "<passwordHint>Ask the admin</p>",
            "fn check(token: &str) -> bool { token == expected }",
            "let tokens = lexer.tokens();",
            "Vec<Token> = Vec::new();",
        ];
        for line in code {
            assert_eq!(secrets(line), line);
        }
    }

    #[test]
    fn a_whole_string_literal_is_replaced_in_every_language() {
        for (text, expected) in [
            // Triple-quoted strings, also over several lines.
            (
                "password = \"\"\"hunter2\"\"\"\nx = 1",
                "password = [redacted]\nx = 1",
            ),
            (
                "password = '''hunter2\nhunter3'''\nx = 1",
                "password = [redacted]\nx = 1",
            ),
            ("password = \"\"\"\nhunter2\n", "password = [redacted]"),
            // Prefixed literals: Python, C, C++, C#, SQL and shell.
            ("password = b'hunter2'", "password = [redacted]"),
            ("password = Rb\"hunter2\"", "password = [redacted]"),
            ("password = f\"hunter2-{x}\"", "password = [redacted]"),
            ("var password = @\"hunter2\";", "var password = [redacted];"),
            ("var password = $\"hunter2\";", "var password = [redacted];"),
            ("password = u8\"hunter2\";", "password = [redacted];"),
            ("PASSWORD = N'hunter2'", "PASSWORD = [redacted]"),
            // Rust raw strings, which may hold quotes.
            ("let password = r\"hunter2\";", "let password = [redacted];"),
            (
                "let password = r#\"hun\"ter2\"#;",
                "let password = [redacted];",
            ),
            (
                "let password = br##\"hun\"#ter2\"##;",
                "let password = [redacted];",
            ),
            // Escaped and doubled quotes.
            (
                "password = \"hun\\\"ter2\"; x()",
                "password = [redacted]; x()",
            ),
            ("password = 'hun\\'ter2'; x()", "password = [redacted]; x()"),
            ("password = 'hun''ter2'; x()", "password = [redacted]; x()"),
            ("password = \"C:\\\"\nx = 1", "password = [redacted]\nx = 1"),
            // JavaScript and Go backticks.
            (
                "const password = `hun ter2`;",
                "const password = [redacted];",
            ),
            ("password := `hun ter2`", "password := [redacted]"),
            // JSON inside a string.
            (
                "\"{\\\"password\\\":\\\"hun ter2\\\",\\\"id\\\":1}\"",
                "\"{\\\"password\\\":[redacted],\\\"id\\\":1}\"",
            ),
            // The same literals as arguments and indexed values.
            (
                "define('DB_PASSWORD', 'hun\\'ter2');",
                "define('DB_PASSWORD', [redacted]);",
            ),
            (
                "os.environ[\"API_KEY\"] = b\"hunter2\"",
                "os.environ[\"API_KEY\"] = [redacted]",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
    }

    #[test]
    fn literal_syntax_that_assigns_no_secret_stays_readable() {
        for text in [
            // The closing quotes of a docstring are not a value.
            "\"\"\"Ask for the token: \"\"\"\ndef ask(): return 1\n\"\"\"Next\"\"\"",
            "const token = `${header}.${body}`;",
            "token = r.token;",
            "let token = b.token;",
            "tokens = \"\"\"a b c\"\"\"",
            "name = r#\"plain\"#",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn yaml_block_secrets_are_replaced_up_to_the_next_key() {
        for (text, expected) in [
            (
                "db:\n  password: |\n    hunter2\n    hunter3\n  user: me\n",
                "db:\n  password: |\n    [redacted]\n  user: me\n",
            ),
            (
                "password: >-\n  hunter2\n\n  hunter3\n\nuser: me\n",
                "password: >-\n  [redacted]\n\nuser: me\n",
            ),
            (
                "- password: |2+ # note\r\n    hunter2\r\n  user: me\r\n",
                "- password: |2+ # note\r\n    [redacted]\r\n  user: me\r\n",
            ),
            ("\"api_key\": |\n hunter2", "\"api_key\": |\n [redacted]"),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
        for text in [
            "description: |\n  hunter2\n",
            "password: |\nuser: me\n",
            "password: |\n",
            "type Token = {\n  token:\n    | string\n    | null;\n}",
            "| token: |\n| ----- |\n",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn url_passwords_are_replaced_without_a_user_and_with_an_at_sign() {
        for (text, expected) in [
            (
                "redis://:hunter2@cache:6379/0",
                "redis://:[redacted]@cache:6379/0",
            ),
            (
                "postgres://u:hun@ter2@db/app",
                "postgres://u:[redacted]@db/app",
            ),
            (
                "[\"amqp://u:hunter2@mq\",\"ops@example.test\"]",
                "[\"amqp://u:[redacted]@mq\",\"ops@example.test\"]",
            ),
            (
                "https://u:hunter2@h?mail=a@b.test",
                "https://u:[redacted]@h?mail=a@b.test",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
        }
        for text in [
            "http://localhost:3000/@scope/pkg",
            "https://example.test/a:b@c",
            "http://[::1]:8080/",
            "see https://example.test: ask ops@example.test",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn pgp_private_key_blocks_and_api_key_headers_are_replaced() {
        assert_eq!(
            secrets(
                "x\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\ny"
            ),
            "x\n[redacted]\ny"
        );
        let public =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----";
        assert_eq!(secrets(public), public);
        assert_eq!(
            secrets("Authorization: ApiKey aHVudGVyMjpodW50ZXIz"),
            "Authorization: ApiKey [redacted]"
        );
    }

    #[test]
    fn words_that_only_start_like_a_provider_token_stay_readable() {
        for text in [
            "gldt-short",
            "the xai-org repository",
            "gsk_config_loader",
            "tskey-auth",
            "ntn_handler and figd_client and sbp_total",
            "maxai-0123456789012345678901234567890123456789012345678901234567890123",
            "pplx-embed-v1",
            "rubygems_mirror_url",
            "AGE-SECRET-KEY-1",
            "dckr_pat_example",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn powershell_secure_strings_are_replaced() {
        assert_replaced(&[
            (
                "$password = ConvertTo-SecureString \"hunter2\" -AsPlainText -Force",
                "$password = ConvertTo-SecureString [redacted] -AsPlainText -Force",
            ),
            (
                "$s = ConvertTo-SecureString -String 'hunter2' -AsPlainText",
                "$s = ConvertTo-SecureString -String [redacted] -AsPlainText",
            ),
            (
                "ConvertTo-SecureString -AsPlainText -Force \"hunter2\"",
                "ConvertTo-SecureString -AsPlainText -Force [redacted]",
            ),
        ]);
        assert_readable(&[
            "$password = ConvertTo-SecureString $env:DB_PW -AsPlainText -Force",
            "$password = ConvertTo-SecureString \"$plain\" -AsPlainText -Force",
            "$password = ConvertTo-SecureString -String \"\"",
            "See ConvertTo-SecureString for \"details\"",
        ]);
    }

    #[test]
    fn ansible_and_make_settings_are_replaced() {
        assert_replaced(&[
            ("ansible_ssh_pass=hunter2", "ansible_ssh_pass=[redacted]"),
            (
                "ansible_become_pass: hunter2",
                "ansible_become_pass: [redacted]",
            ),
            ("sudoPass: \"hunter2\"", "sudoPass: [redacted]"),
            ("DB_PASSWORD ?= hunter2", "DB_PASSWORD ?= [redacted]"),
            ("DB_PASSWORD?=hunter2", "DB_PASSWORD?=[redacted]"),
            ("password ??= \"hunter2\";", "password ??= [redacted];"),
        ]);
        assert_readable(&[
            "sshpass: command not found",
            "DB_PASSWORD ?= $(shell pass show db)",
            "this.token ??= readToken();",
            "password ??= fallback;",
            "let bypass = 1; compass: north",
        ]);
    }

    #[test]
    fn cdata_secrets_are_replaced_through_their_end() {
        assert_replaced(&[
            (
                "<password><![CDATA[hun<ter2]]></password>",
                "<password>[redacted]</password>",
            ),
            (
                "<property name=\"password\"><![CDATA[hunter2x9]]></property>",
                "<property name=\"password\">[redacted]</property>",
            ),
            ("<token><![CDATA[cut off", "<token>[redacted]"),
        ]);
        assert_readable(&[
            "<password><![CDATA[]]></password>",
            "<string name=\"password\"><![CDATA[Your password]]></string>",
            "<name><![CDATA[hunter2x9]]></name>",
        ]);
    }

    #[test]
    fn oracle_passwords_in_double_quotes_are_replaced() {
        assert_replaced(&[(
            "ALTER USER bob IDENTIFIED BY \"hunter2\";",
            "ALTER USER bob IDENTIFIED BY [redacted];",
        )]);
        assert_readable(&[
            "sql = \"ALTER USER bob IDENTIFIED BY \" + quote(pw) + \";\"",
            "sql = \"ALTER USER bob IDENTIFIED BY \"+pw+\";\"",
            "IDENTIFIED BY \"$PW\"",
            "echo PASSWORD \"hunter2\"",
        ]);
    }

    #[test]
    fn slack_configuration_tokens_and_signed_azure_urls_are_replaced() {
        let signature = "abcDEF123%2Fxyz456abcDEF123xyz456abcDEF123xyz4%3D";
        assert_eq!(
            secrets(&format!(
                "https://a.blob.core.windows.net/c?sv=2020&sig={signature}&se=1"
            )),
            "https://a.blob.core.windows.net/c?sv=2020&sig=[redacted]&se=1"
        );
        let url_safe = "0123456789abcdefghij-ABCDEFGHIJ_0123456789abcdefghij";
        assert_eq!(
            secrets(&format!("https://x.test/v?a=1&amp;sig={url_safe}&amp;b=2")),
            "https://x.test/v?a=1&amp;sig=[redacted]&amp;b=2"
        );
        for token in [
            concat!("xoxe-", "1-My0xLTEyMzQ1Njc4OTAtMTIzNDU2"),
            concat!("xoxc-", "1234567890-abcdef"),
            concat!("xoxd-", "abcdef0123%2Bxyz%3D"),
        ] {
            assert_eq!(secrets(&format!("a {token} b")), "a [redacted] b");
        }
        assert_readable(&[
            "https://x.test/?sig=short&x=1",
            "def verify(msg, sig=None, key=None): return check(msg, sig, key)",
            "xoxe-short",
        ]);
    }

    #[test]
    fn a_directive_with_a_redacted_value_is_left_as_it_is() {
        for text in ["ENV PASSWORD \"value\":", "ENV TOKEN r#\"a\"#b"] {
            let once = secrets(text).into_owned();
            assert_eq!(secrets(&once), once, "{text}");
        }
    }

    #[test]
    fn templates_that_hold_text_of_their_own_are_replaced_whole() {
        assert_replaced(&[
            ("password = `hunter2!${tenant}`;", "password = [redacted];"),
            ("password = `${tenant}hunter2`;", "password = [redacted];"),
            // An escaped `$` starts no expression, so all of it is text.
            (r"apiKey = `hunter2!\${literal}`;", "apiKey = [redacted];"),
            (r"apiKey = `hun\`ter2`;", "apiKey = [redacted];"),
            (
                "const password = `hunter2\nhunter3\n`;\nnext();",
                "const password = [redacted];\nnext();",
            ),
            (
                "password = `${a ? `x${b}` : { c: 1 }.c}hunter2`; ok",
                "password = [redacted]; ok",
            ),
            (
                "const password: string = `hunter2${x}`;",
                "const password: string = [redacted];",
            ),
            ("{ password: `hunter2-${env}` }", "{ password: [redacted] }"),
            // What an expression in a template assigns is looked at too.
            (
                "token = `${f({ password: \"hunter2\" })}`;",
                "token = `${f({ password: [redacted] })}`;",
            ),
        ]);
        assert_readable(&[
            "const token = `${header}.${body}`;",
            "const token = `${a ? `${b}` : c}`;",
            "const token = `${prefix}-${id}`;",
            "const token: string = `${readToken()}`;",
            "const token = ``;",
            "const label = `hunter2${x}`;",
        ]);
    }

    /// Rust, PHP and shell strings go on over lines, and the one line that an outline shows of any
    /// string, or a line cut at its length limit, holds no closing quote.
    #[test]
    fn literals_that_do_not_end_on_their_line_are_replaced() {
        assert_replaced(&[
            (
                "const PASSWORD: &str = \"hunter2 a\nhunter3\";\nfn f() {}",
                "const PASSWORD: &str = [redacted];\nfn f() {}",
            ),
            (
                "const PASSWORD = 'hunter2 a\nhunter3';\nf('x');",
                "const PASSWORD = [redacted];\nf('x');",
            ),
            ("API_KEY=\"hunter2 a b", "API_KEY=[redacted]"),
            (
                "API_KEY=\"!hunter2 a b\r\nx: 1",
                "API_KEY=[redacted]\r\nx: 1",
            ),
            (
                "let API_KEY: &str = \"hunter2 a",
                "let API_KEY: &str = [redacted]",
            ),
            (
                "let API_KEY: &str = r#\"hunter2 a",
                "let API_KEY: &str = [redacted]",
            ),
            ("const password = `hunter2 a", "const password = [redacted]"),
            (
                "let password = String::from(\"hunter2 a",
                "let password = String::from([redacted]",
            ),
            (
                "const TOKEN: Option<&str> = Some(\"hunter2 a",
                "const TOKEN: Option<&str> = Some([redacted]",
            ),
            (
                "var apiKey string = `hunter2 a",
                "var apiKey string = [redacted]",
            ),
            (
                "password = `hunter2 a\r\nx: 1",
                "password = [redacted]\r\nx: 1",
            ),
        ]);
        assert_readable(&[
            // These quotes close a string that began before the name.
            "print(\"password: \" + name)\nprint(\"b\")",
            "log('it is the token: ' + x);\nf('y');",
            "echo \"password: \"$x\necho \"b\"",
            "Use `token: ` in the header.\nMore prose.\nThen `other`.",
            "say(\"token:\"); go();\nsay(\"b\");",
            // Nothing follows the quote.
            "password = \"\nx = 1",
        ]);
        // A quote that nothing closes takes its own line only.
        let far = format!("password = \"hunter2 a\n{}\"", "x = 1\n".repeat(2_000));
        assert!(secrets(&far).starts_with("password = [redacted]\nx = 1\n"));
    }

    #[test]
    fn windows_command_names_are_recognized() {
        assert_replaced(&[
            (
                "curl.exe -u bob:hunter2\r\n",
                "curl.exe -u bob:[redacted]\r\n",
            ),
            (
                "CURL.EXE --user bob:hunter2",
                "CURL.EXE --user bob:[redacted]",
            ),
            (
                "& \"C:\\Program Files\\curl.exe\" -u bob:hunter2",
                "& \"C:\\Program Files\\curl.exe\" -u bob:[redacted]",
            ),
            ("mysql.exe -phunter2", "mysql.exe -p[redacted]"),
            (
                "MySQL.exe -u root -phunter2",
                "MySQL.exe -u root -p[redacted]",
            ),
            (
                "'C:\\bin\\mysqldump.exe' -phunter2",
                "'C:\\bin\\mysqldump.exe' -p[redacted]",
            ),
            (
                "\"/usr/bin/mysql\" -phunter2",
                "\"/usr/bin/mysql\" -p[redacted]",
            ),
            ("SQLCMD.EXE -P hunter2", "SQLCMD.EXE -P [redacted]"),
            (
                "docker.exe login -u bob -p hunter2",
                "docker.exe login -u bob -p [redacted]",
            ),
            // A line continues after a backtick in PowerShell and after `^` in a batch file.
            (
                "curl.exe `\r\n  -u bob:hunter2",
                "curl.exe `\r\n  -u bob:[redacted]",
            ),
            (
                "mysql.exe -u root ^\r\n  -phunter2",
                "mysql.exe -u root ^\r\n  -p[redacted]",
            ),
        ]);
        assert_readable(&[
            "curl.example -u bob:hunter2",
            "mysql.exec -phunter2",
            "curl.exe -u $user:$password",
            "libcurl.exe-notes -u a:b",
            "docker.exe run -p 8080:80 login",
            "mysql.exe -u root\r\nssh -phunter2",
        ]);
    }

    /// A hostile file is as large as a file that is read, 256 KiB, and repeats what makes a scanner
    /// look back or ahead. Linear scanners need milliseconds; one that is quadratic needs many
    /// seconds in a debug build.
    #[test]
    fn hostile_repetition_is_scanned_in_linear_time() {
        for unit in [
            "\"\"\"token:\"\"\"",
            "\"\"\"token:\"\"\" ",
            "'''token='''\"\"\"token:\"\"\"",
            "token=`a ",
            "token=`${",
            "token=`${a}",
            "token=`${`",
            "token=`\\`",
            "token=`${{}}` ",
            "token: a=`${`}`",
            "curl.exe `\n",
            "token=\"a\\\"",
            "token='a\n",
            "a' token='b\n",
            "` token=`a\n",
            "token=\"a\ntoken='b\n",
            "token: a=\"b",
            "mysql.exe ^\n",
            "\"mysql.exe\" -p ",
            "token=\"\\\"",
            "token='''' ",
            "token=r#\"a\" ",
            "token=r######",
            "token: |\n\n",
            "token: |\n  token: |\n",
            "token: |",
            "token: | # ",
            "\"token\",",
            "<token>",
            "a://b:c@",
            "://:",
            "a_token",
            "--token ",
            "--token \"",
            "curl ",
            "curl -u a:b ",
            "curl -u a:b \\\n",
            "cookie: ",
            "cookie: a=b;",
            "authorization: ",
            "token=\"a\" + ",
            "token=\"a\"+\"b\" ",
            "token: ",
            "token: a=\"",
            "token:a:a:a:a:a:a:a:a",
            "token[",
            "token[a]=\"b\"",
            "token string=\"b\" ",
            "token=='b1",
            "ENV token a\n",
            "ENV ",
            "#define token \"a\"\n",
            "mysql ",
            "mysql -p ",
            "mysql -pa1 ",
            "mysql \\\n",
            "sshpass -p ",
            "redis-cli -a \"",
            "\"token\" value=",
            "a\",r#\"\n\"",
            "token_2=/::",
            "token:|",
            "=,token",
            "authorization=",
            "authorization==",
            "${token:-",
            "${token:a",
            "token||'b1",
            "token ||\n",
            "token or 'b1",
            "token(\"",
            "token{'a'",
            "_token_",
            "_-._",
            "name: token\n",
            "name: token value: a",
            "name:token\nvalue:a #",
            "\"name\":\"token\",\"value\":\"",
            "<key>token</key><string>",
            "<a name=\"token\">",
            "PASSWORD '",
            "identified by '",
            "identified with a by ",
            "password:\n",
            "docker login ",
            "mongo -p ",
            "Private-Lines: 1\nAAAA\n",
            "<token><![CDATA[",
            "<a name=\"token\"><![CDATA[a]]>",
            "ConvertTo-SecureString -a ",
            "ConvertTo-SecureString \"\\\"",
            "token?=(",
            "token??=\"",
            "identified by \"",
            "?sig=a",
            "1//0",
            "ops_eyJ",
        ] {
            let scan = |size: usize| {
                let mut text = unit.repeat(size / unit.len());
                text.push('(');
                let started = std::time::Instant::now();
                let _ = secrets(&text);
                started.elapsed()
            };
            let elapsed = scan(262_144);
            // A slow or busy machine may need longer than that. Four times the text then takes a
            // linear scanner about 4 times as long, and a quadratic one 16 times.
            assert!(
                elapsed.as_secs() < 3 || elapsed < scan(65_536) * 8,
                "{unit:?} took {elapsed:?}"
            );
        }
    }

    #[test]
    fn every_literal_of_a_concatenation_is_replaced() {
        for (text, expected) in [
            ("password = \"hun\" + \"ter2\";", "password = [redacted];"),
            (
                "String apiKey = \"hun\"\n    + \"ter\"\n    + \"two\";",
                "String apiKey = [redacted];",
            ),
            (
                "set(\"password\", 'hun' + 'ter2')",
                "set(\"password\", [redacted])",
            ),
            (
                "password = \"hun\" + suffix",
                "password = [redacted] + suffix",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
        }
    }

    #[test]
    fn command_line_secrets_are_replaced() {
        for (text, expected) in [
            (
                "mysql --password hunter2 -u root",
                "mysql --password [redacted] -u root",
            ),
            (
                "app --db-password 'hun ter' run",
                "app --db-password [redacted] run",
            ),
            ("app --api-key \"abc\"", "app --api-key [redacted]"),
            (
                "curl -u admin:hunter2 https://x.test",
                "curl -u admin:[redacted] https://x.test",
            ),
            (
                "curl -s \\\n  --user 'admin:hun ter2' \\\n  https://x.test",
                "curl -s \\\n  --user 'admin:[redacted]' \\\n  https://x.test",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
        }
        for text in [
            "pass --token to sign in",
            "app --token TOKEN --password <password>",
            "app --token $TOKEN --password \"$PASSWORD\" --api-key \"${KEY2}\"",
            "run(\"app --token \" + token1 + \"x\")",
            "--password-file secret2.txt",
            "--max-tokens 4096",
            "docker run -u 1000:1000 app2",
            "curl -u \"$NAME:$PASSWORD\" https://x.test",
            "curl https://x.test\ndocker run -u root:wheel2 app",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn bare_authorization_values_and_session_cookies_are_replaced() {
        for (text, expected) in [
            (
                "Authorization: 0123456789abcdefABCDEF",
                "Authorization: [redacted]",
            ),
            (
                "headers[\"Authorization\"] = \"0123456789abcdefABCDEF\"",
                "headers[\"Authorization\"] = \"[redacted]\"",
            ),
            (
                "Set-Cookie: sid=0123456789abcdefAB; Domain=app2.staging.example.test; Path=/",
                "Set-Cookie: sid=[redacted]; Domain=app2.staging.example.test; Path=/",
            ),
            (
                "{\"Cookie\": \"a=1; s=0123456789abcdefAB\", \"Authorization\": \"0123456789abcdefABCDEF\"}",
                "{\"Cookie\": \"a=1; s=[redacted]\", \"Authorization\": \"[redacted]\"}",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
        }
        for text in [
            "authorization: string;",
            "authorization = build_oauth2_authorization_header(user)",
            "Authorization: AWS4-HMAC-SHA256 Credential=",
            "authorization == expected_authorization_2",
            "cookie = parse_cookie(request)",
            "Set-Cookie: theme=dark; Max-Age=31536000; SameSite=Lax",
            "cookies: enabled",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn service_passwords_named_pass_are_replaced_but_other_passes_are_not() {
        for text in [
            "smtp_pass=hunter2",
            "MAIL_PASS=hunter2",
            "EMAIL_PASS=hunter2",
            "mysql-pass: hunter2",
            "appSmtpPass = 'hunter2'",
            "redis_pass: hunter2",
            "storeMailPass = hunter2",
        ] {
            let redacted = secrets(text);
            assert!(!redacted.contains("hunter2"), "{text} -> {redacted}");
        }
        for text in [
            "render_pass = \"shadow1\"",
            "first_pass = 3",
            "bypass: true",
            "r8_unorm",
            "dapi_client",
            "12:AA",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn a_secret_given_to_a_declared_name_is_replaced_and_its_type_kept() {
        for (text, expected) in [
            // Rust, TypeScript, Kotlin, Swift and Python put the type after the name.
            (
                "const API_KEY: &str = \"hunter2\";",
                "const API_KEY: &str = [redacted];",
            ),
            (
                "static DB_PASSWORD: &'static str = \"hunter2\";",
                "static DB_PASSWORD: &'static str = [redacted];",
            ),
            (
                "private readonly apiKey: string = 'hunter2';",
                "private readonly apiKey: string = [redacted];",
            ),
            (
                "const token: string | undefined = \"hunter2\";",
                "const token: string | undefined = [redacted];",
            ),
            (
                "val dbPassword: String = \"hunter2\"",
                "val dbPassword: String = [redacted]",
            ),
            (
                "var authToken: String? = \"hunter2\"",
                "var authToken: String? = [redacted]",
            ),
            ("api_key: str = 'hunter2'", "api_key: str = [redacted]"),
            (
                "password: Optional[str] = \"hunter2\"",
                "password: Optional[str] = [redacted]",
            ),
            (
                "def connect(password: str = \"hunter2\", port: int = 1):",
                "def connect(password: str = [redacted], port: int = 1):",
            ),
            (
                "const secret: []const u8 = \"hunter2\";",
                "const secret: []const u8 = [redacted];",
            ),
            (
                "CONF_TOKEN: Final = \"hunter2\"",
                "CONF_TOKEN: Final = [redacted]",
            ),
            // Go puts it after the name without a colon, and C has the size there.
            (
                "var dbPassword string = \"hunter2\"",
                "var dbPassword string = [redacted]",
            ),
            (
                "static char password[] = \"hunter2\";",
                "static char password[] = [redacted];",
            ),
            (
                "char db_password[MAX_LEN] = \"hun\" + \"ter2\";",
                "char db_password[MAX_LEN] = [redacted];",
            ),
            // A hash entry and a comparison, when the value looks generated.
            ("password => \"hunter2-raw-1\"", "password => [redacted]"),
            (
                "if token == \"hunter2-raw-1\" {",
                "if token == [redacted] {",
            ),
            (
                "if (apiKey !== 'hunter2-raw-1') {",
                "if (apiKey !== [redacted]) {",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
    }

    #[test]
    fn a_declaration_that_holds_no_secret_stays_readable() {
        for text in [
            "def login(password: str, kind: str = \"basic\"):",
            "interface A { password: string; kind: \"basic\" }",
            "function f(token: string, kind = \"basic\") {}",
            "token: Optional[str] = None",
            "token: str = \"\"",
            "let token: &str = &header[7..];",
            "const token: string = await read(\"path\");",
            "token ::= \"a\" | \"b\"",
            "Kind::Token => \"token\",",
            "Self::Password => \"password\",",
            "if token == \"bearer\" {",
            "if grant_type == \"password\" {",
            "token[0] = '-';",
            "tokens[1] = \"hunter2\"",
            "var tokenizer string = \"hunter2\"",
            "max_tokens: int = \"4096\"",
        ] {
            assert_eq!(secrets(text), text, "{text}");
            assert_eq!(crate::Config::default().redact(text), text, "{text}");
        }
    }

    #[test]
    fn secrets_in_directives_and_settings_files_are_replaced() {
        for (text, expected) in [
            (
                "#define DB_PASSWORD \"hunter2\"\n",
                "#define DB_PASSWORD [redacted]\n",
            ),
            (
                "  # define API_KEY \"hunter2\" // note",
                "  # define API_KEY [redacted] // note",
            ),
            (
                "FROM x\nENV DB_PASSWORD hunter2\nRUN y",
                "FROM x\nENV DB_PASSWORD [redacted]\nRUN y",
            ),
            ("ENV API_KEY \"hun ter2\"\r\n", "ENV API_KEY [redacted]\r\n"),
            (
                "<add key=\"ApiKey\" value=\"hunter2\" />",
                "<add key=\"ApiKey\" value=[redacted] />",
            ),
            (
                "<property name=\"db.password\"\n  value='hunter2'/>",
                "<property name=\"db.password\"\n  value=[redacted]/>",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
        for text in [
            "#define SECRET_KEY OTHER_KEY",
            "#define MAX_TOKENS \"12\"",
            "ENV DB_PASSWORD $PASSWORD",
            "ENV PASSWORD must be set before the build",
            "ENVIRONMENT PASSWORD hunter2",
            "ENV APP_NAME hunter2",
            "<input name=\"password\" values=\"a\" />",
            "<add key=\"Theme\" value=\"dark\" />",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    #[test]
    fn passwords_given_to_a_client_with_a_short_flag_are_replaced() {
        for (text, expected) in [
            (
                "mysql -u root -phunter2 shop",
                "mysql -u root -p[redacted] shop",
            ),
            (
                "/usr/bin/mysqldump -uroot \\\n  -p'hun ter2' shop",
                "/usr/bin/mysqldump -uroot \\\n  -p[redacted] shop",
            ),
            (
                "run(\"mariadb -phunter2\")",
                "run(\"mariadb -p[redacted]\")",
            ),
            (
                "sshpass -p hunter2 ssh host",
                "sshpass -p [redacted] ssh host",
            ),
            (
                "redis-cli -h cache -a hunter2 ping",
                "redis-cli -h cache -a [redacted] ping",
            ),
        ] {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
        for text in [
            "mysql -u root -p shop",
            "mysql -p$PASSWORD shop",
            "mysql -p\"$PASSWORD\" shop",
            "mysql -p<password>",
            "mysql -pPASSWORD",
            "docker run --name mysql -p3306:3306 mysql:8",
            "sshpass -p \"$PASSWORD\" ssh host",
            "sshpass -e ssh host",
            "redis-cli -a $AUTH ping",
            "mysqlx -phunter2",
            "mysql\nmkdir -parents1",
        ] {
            assert_eq!(secrets(text), text, "{text}");
        }
    }

    fn assert_replaced(cases: &[(&str, &str)]) {
        for &(text, expected) in cases {
            assert_eq!(secrets(text), expected, "{text}");
            assert_eq!(secrets(expected), expected, "not stable: {expected}");
            assert_eq!(crate::Config::default().redact(text), expected, "{text}");
        }
    }

    fn assert_readable(texts: &[&str]) {
        for &text in texts {
            assert_eq!(secrets(text), text, "{text}");
            assert_eq!(crate::Config::default().redact(text), text, "{text}");
        }
    }

    #[test]
    fn private_nested_numbered_and_environment_names_are_sensitive() {
        assert_replaced(&[
            // A leading underscore marks a private field in Python, C#, Dart and TypeScript.
            (
                "self._password = \"hunter2\"",
                "self._password = [redacted]",
            ),
            (
                "private string _apiKey = \"hunter2\";",
                "private string _apiKey = [redacted];",
            ),
            ("__token = 'hunter2'", "__token = [redacted]"),
            // `__` separates the levels of nested settings in .NET, Django and pydantic.
            ("SMTP__PASSWORD=hunter2", "SMTP__PASSWORD=[redacted]"),
            ("Smtp__Password: hunter2", "Smtp__Password: [redacted]"),
            ("DB_PASSWORD_PROD=hunter2", "DB_PASSWORD_PROD=[redacted]"),
            (
                "api-key-staging: \"hunter2\"",
                "api-key-staging: [redacted]",
            ),
            ("API_KEY_2=hunter2", "API_KEY_2=[redacted]"),
            ("password1 = 'hunter2'", "password1 = [redacted]"),
        ]);
        assert_readable(&[
            "TOKEN_LIMIT_PROD=hunter2",
            "password_product = \"hunter2\"",
            "token_123 = \"hunter2\"",
            "PASSWORD_MIN_LENGTH=12",
            "_tokenizer = \"hunter2\"",
        ]);
    }

    #[test]
    fn a_name_without_a_value_does_not_take_the_next_line() {
        assert_readable(&[
            "DB_PASSWORD=\nDB_HOST=localhost\n",
            "API_TOKEN=\r\nLOG_LEVEL=debug\r\n",
            "if not token:\n    return {\"base\": \"invalid\"}\n",
            "if not self.token:\n    return\n",
            "if password:\n    raise\n",
            "while token:\n    advance()\n    continue\n",
            "password:\n  description: shown once\n",
            "password:\n  required:\n",
        ]);
        assert_replaced(&[
            ("password:\n  hunter2\n", "password:\n  [redacted]\n"),
            (
                "password:\n  \"hunter2\"\nuser: me",
                "password:\n  [redacted]\nuser: me",
            ),
            (
                "const apiToken =\n  \"hunter2\";",
                "const apiToken =\n  [redacted];",
            ),
        ]);
    }

    #[test]
    fn a_reference_to_another_sensitive_name_stays_readable() {
        assert_readable(&[
            "token = self.token",
            "self.token = self._session.access_token",
            "self._password = password",
            "self._api_key = given",
            "login(password=self._password, user=user)",
            "Client(token=token, timeout=3)",
            "Client(host, token=token)",
            "{CONF_PASSWORD: TEST_PASSWORD, CONF_HOST: \"a\"}",
            "password = user_input.password",
            "password = var.db_password",
            "client = Client(secret: this.secret)",
        ]);
        assert_replaced(&[
            // Without a sign that it is code, it may be a weak password.
            ("password: my_password", "password: [redacted]"),
            ("DB_PASSWORD=password", "DB_PASSWORD=[redacted]"),
            ("PASSWORD=hunter.two", "PASSWORD=[redacted]"),
            (
                "{password: hunter2, user: me}",
                "{password: [redacted] user: me}",
            ),
        ]);
    }

    #[test]
    fn an_empty_value_is_no_secret() {
        assert_readable(&[
            "password = \"\"",
            "let token = '';",
            "{\"password\": \"\", \"user\": \"me\"}",
            "\"{\\\"password\\\":\\\"\\\"}\"",
            "const token = ``;",
            "data.get(\"token\", \"\")",
            "<add key=\"ApiKey\" value=\"\" />",
        ]);
        assert_replaced(&[
            ("password = \"\" + \"hunter2\"", "password = [redacted]"),
            ("password = \" \"", "password = [redacted]"),
        ]);
    }

    #[test]
    fn the_default_of_a_sensitive_setting_is_replaced() {
        assert_replaced(&[
            // Shell, Docker Compose and Spring.
            (
                "password: ${DB_PASSWORD:-hunter2}",
                "password: ${DB_PASSWORD:-[redacted]}",
            ),
            (
                "echo \"${API_TOKEN:=hunter2}\"",
                "echo \"${API_TOKEN:=[redacted]}\"",
            ),
            (
                "password=${db.password:hunter2}",
                "password=${db.password:[redacted]}",
            ),
            // JavaScript, PHP and Python.
            (
                "const password = process.env.DB_PASSWORD || \"hunter2-raw\";",
                "const password = process.env.DB_PASSWORD || [redacted];",
            ),
            (
                "key: process.env[\"API_KEY\"] ??\n  'hunter2-raw',",
                "key: process.env[\"API_KEY\"] ??\n  [redacted],",
            ),
            (
                "$pw = getenv('DB_PASSWORD') ?: 'hunter2-raw';",
                "$pw = getenv('DB_PASSWORD') ?: [redacted];",
            ),
            (
                "pw = os.environ.get(\"DB_PASSWORD\") or \"hunter2-raw\"",
                "pw = os.environ.get(\"DB_PASSWORD\") or [redacted]",
            ),
        ]);
        assert_readable(&[
            "echo ${TOKEN:0:8} ${TOKEN: -4} ${TOKEN:4}",
            "${TOKEN:?set TOKEN first} ${TOKEN:+set}",
            "password: ${DB_PASSWORD:-$OTHER}",
            "password: ${DB_PASSWORD:-}",
            "format!(\"${token:>8} ${token:.2}\")",
            "${MAX_TOKENS:-hunter2}",
            "const token = given() || \"\";",
            "if (!token || kind === \"hunter2-raw\") {}",
            "const mode = token ?? \"none\";",
            "ask for a password or \"passkey\"",
        ]);
    }

    #[test]
    fn a_generated_value_given_to_a_sensitive_call_or_constructor_is_replaced() {
        assert_replaced(&[
            (
                "builder.setPassword(\"hunter2-raw\")",
                "builder.setPassword([redacted])",
            ),
            (
                ".password(\"hunter2-raw\").build()",
                ".password([redacted]).build()",
            ),
            (
                "std::string password{\"hunter2-raw\"};",
                "std::string password{[redacted]};",
            ),
            (
                "SET PASSWORD FOR 'bob' = PASSWORD('hunter2-raw');",
                "SET PASSWORD FOR 'bob' = PASSWORD([redacted]);",
            ),
            (
                "static TOKEN: Option<&str> = Some(\"hunter2\");",
                "static TOKEN: Option<&str> = Some([redacted]);",
            ),
            (
                "let secret: SecretString = SecretString::new(\"hunter2\");",
                "let secret: SecretString = SecretString::new([redacted]);",
            ),
        ]);
        assert_readable(&[
            "input_password(\"Enter your password\")",
            "get_token(\"session\")",
            "reset_password(user, \"hunter2-raw\")",
            "tokens(\"hunter2-raw\")",
            "let token: Token = Token::parse(\"hunter2\");",
            "let token: Option<&str> = Some(\"\");",
        ]);
    }

    #[test]
    fn a_value_next_to_the_name_it_belongs_to_is_replaced() {
        assert_replaced(&[
            // Kubernetes and Docker Compose, then an ECS task definition.
            (
                "- name: DB_PASSWORD\n  value: hunter2\n- name: A",
                "- name: DB_PASSWORD\n  value: [redacted]\n- name: A",
            ),
            (
                "- name: DB_PASSWORD\r\n  value: hun ter2 # note\r\n",
                "- name: DB_PASSWORD\r\n  value: [redacted] # note\r\n",
            ),
            (
                "- name: \"API_KEY\"\n  value: \"hunter2\"",
                "- name: \"API_KEY\"\n  value: [redacted]",
            ),
            (
                "{\"name\": \"DB_PASSWORD\", \"value\": \"hunter2\"}",
                "{\"name\": \"DB_PASSWORD\", \"value\": [redacted]}",
            ),
            (
                "[{\"Key\":\"ApiKey\",\n\"Value\":\"hunter2\"}]",
                "[{\"Key\":\"ApiKey\",\n\"Value\":[redacted]}]",
            ),
            // An element that names the setting in an attribute, and a property list.
            (
                "<property name=\"password\">hunter2-raw</property>",
                "<property name=\"password\">[redacted]</property>",
            ),
            (
                "<key>ApiKey</key>\n\t<string>hunter2-raw</string>",
                "<key>ApiKey</key>\n\t<string>[redacted]</string>",
            ),
        ]);
        assert_readable(&[
            "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db\n",
            "- name: DB_PASSWORD\n  value: $(OTHER)\n",
            "- name: DB_PASSWORD\n  value: {{ .Values.password }}\n",
            "- name: DB_HOST\n  value: hunter2\n",
            "- name: DB_PASSWORD\n- name: B\n  value: hunter2\n",
            "{\"name\": \"password\", \"value\": \"\"}",
            "{\"name\": \"password\", \"value\": null}",
            "<string name=\"error_password\">The password needs 8 letters</string>",
            "<string name=\"password\">Password</string>",
            "<key>Theme</key>\n<string>hunter2-raw</string>",
        ]);
    }

    #[test]
    fn passwords_in_sql_statements_are_replaced() {
        assert_replaced(&[
            (
                "CREATE USER 'bob'@'%' IDENTIFIED BY 'hunter2';",
                "CREATE USER 'bob'@'%' IDENTIFIED BY [redacted];",
            ),
            (
                "alter user bob identified with mysql_native_password by 'hun''ter2';",
                "alter user bob identified with mysql_native_password by [redacted];",
            ),
            (
                "CREATE USER bob IDENTIFIED WITH 'caching_sha2_password' BY 'hunter2';",
                "CREATE USER bob IDENTIFIED WITH 'caching_sha2_password' BY [redacted];",
            ),
            (
                "CREATE ROLE bob LOGIN PASSWORD 'hunter2' SUPERUSER;",
                "CREATE ROLE bob LOGIN PASSWORD [redacted] SUPERUSER;",
            ),
            (
                "alter role bob with encrypted password 'hunter2';",
                "alter role bob with encrypted password [redacted];",
            ),
        ]);
        assert_readable(&[
            "the password 'abc' is too short",
            "grouped by 'name'",
            "identified by its 'name'",
            "f\"ALTER ROLE bob PASSWORD '{password}'\"",
            "ALTER ROLE bob PASSWORD '%s'",
            "ALTER ROLE bob PASSWORD ''",
            "'WITH PASSWORD ' + quote(password) + ' x'",
        ]);
    }

    #[test]
    fn more_clients_shell_settings_and_glued_flags_are_covered() {
        assert_replaced(&[
            (
                "docker login -u bob -p hunter2 ghcr.io",
                "docker login -u bob -p [redacted] ghcr.io",
            ),
            (
                "mongosh -u bob -p hunter2 shop",
                "mongosh -u bob -p [redacted] shop",
            ),
            (
                "mongodump -u bob -p 'hun ter2'",
                "mongodump -u bob -p [redacted]",
            ),
            (
                "sqlcmd -S db -U sa -P hunter2",
                "sqlcmd -S db -U sa -P [redacted]",
            ),
            (
                "redis-cli --pass hunter2 ping",
                "redis-cli --pass [redacted] ping",
            ),
            (
                "curl -sS -ubob:hunter2 https://x.test",
                "curl -sS -ubob:[redacted] https://x.test",
            ),
            (
                "setx DB_PASSWORD hunter2\r\n",
                "setx DB_PASSWORD [redacted]\r\n",
            ),
            (
                "  setenv API_TOKEN 'hun ter2'",
                "  setenv API_TOKEN [redacted]",
            ),
        ]);
        assert_readable(&[
            "docker run -p 8080:80 app",
            "docker login -u bob --password-stdin",
            "docker login -u bob -p $TOKEN",
            "mongosh -u bob -p",
            "mongo --port 27017 -p",
            "sqlcmd -S db -p hunter2",
            "app --pass one --bypass hunter2",
            "curl -url https://x.test:8080",
            "setx PATH hunter2",
            "setenv PASSWORD to the value you were given",
        ]);
    }

    #[test]
    fn more_provider_tokens_are_replaced_and_their_prefixes_alone_are_not() {
        let digits = "0123456789abcdefghijABCDEFGHIJ".repeat(9);
        let upper = digits.to_uppercase();
        let hex = "0123456789abcdef".repeat(4);
        for token in [
            format!("NRAK-{}", &upper[..27]),
            format!("pscale_tkn_{}", &digits[..43]),
            format!("pscale_pw_{}", &digits[..43]),
            format!("EZAK{}", &digits[..54]),
            format!("sq0csp-{}", &digits[..43]),
            format!("sq0atp-{}", &digits[..22]),
            format!(
                "pat-na1-{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[..4],
                &hex[..4],
                &hex[..4],
                &hex[..12]
            ),
            format!("fm2_{}", &digits[..150]),
            format!("ops_eyJ{}", &digits[..260]),
            format!("ABSK{}=", &digits[..131]),
            format!("tfp_{}", &digits[..59]),
            format!("1//0{}", &digits[..90]),
        ] {
            assert_eq!(
                secrets(&format!("a {token} b")),
                "a [redacted] b",
                "{token}"
            );
        }
        assert_replaced(&[(
            "Public-Lines: 1\nAAAA\nPrivate-Lines: 2\nAAAAhunter\nBBBBtwo=\nPrivate-MAC: 00ff\n",
            "Public-Lines: 1\nAAAA\nPrivate-Lines: 2\n[redacted]\nPrivate-MAC: 00ff\n",
        )]);
        assert_readable(&[
            "NRAK-short pscale_tkn_ EZAKI sq0csp- pat-na1-region fm2_radio",
            "ops_eyJ ABSKIP tfp_probability 1//0 http://a.test/1//0/b",
            "Private-Lines: how many lines follow",
        ]);
    }
}
