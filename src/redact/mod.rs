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
    each_bare_bearer, each_curl_password, each_flag_secret, each_header_secret, each_markup_secret,
    each_quoted_key_value, each_sensitive_assignment, each_yaml_block_secret,
    may_match_auth_header, may_match_twilio_sk, may_match_url_password, may_match_word_prefix,
    may_match_xox, replace_spans,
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
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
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
    // 46: A bare `Bearer <token>` outside an `Authorization:` header. The zero-regex scanner
    // `each_bare_bearer` also skips all-lowercase English words (e.g. `bearer responsibilities`).
    r#"(?i)((?-u:\b)bearer[ \t]+)[A-Za-z0-9._~+/=-]{16,}"#,
    // 47: A value assigned to a name that ends in a sensitive word (`KEY`: snake, kebab, dotted,
    // camelCase or PascalCase), as in an environment dump,
    // connection string, or config file. `max_tokens: 4096` does not end in one, so it is left
    // alone. The scanner in `each_sensitive_assignment` also skips obvious code syntax (type
    // annotations, function calls, comparison operators, and inline prose) so ordinary source code
    // is not mangled.
    concat!(
        r#"((?:(?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|token|password|passwd|passphrase|pwd|db[_-]?pass|(?:smtp|email|mail|mysql|postgres|redis|ftp)[_-]?pass|(?:api|access|account|private|secret|signing|encryption|master|session|auth|client|hmac|webhook|app)[_-]?key|secret[_-]?key[_-]?base|credentials?))|(?-u:[A-Za-z0-9])(?:S(?i-u:ecret|ecret[_-]?key|ecret[_-]?key[_-]?base|igning[_-]?key|ession[_-]?key|mtp[_-]?pass)|T(?i-u:oken)|P(?i-u:assword|asswd|assphrase|wd|rivate[_-]?key|ostgres[_-]?pass)|D(?i-u:b[_-]?pass)|A(?i-u:pi[_-]?key|ccess[_-]?key|ccount[_-]?key|uth[_-]?key|pp[_-]?key)|E(?i-u:ncryption[_-]?key|mail[_-]?pass)|M(?i-u:aster[_-]?key|(?:ail|ysql)[_-]?pass)|R(?i-u:edis[_-]?pass)|F(?i-u:tp[_-]?pass)|C(?i-u:lient[_-]?key|redentials?)|H(?i-u:mac[_-]?key)|W(?i-u:ebhook[_-]?key)))(?:\\?["'])?\s*[=:]\s*)(?:(?:"#,
        string_literal!(),
        r#")(?:\s*\+\s*(?:"#,
        string_literal!(),
        r#"))*|`[^`\n]*`|[^\s"';]+)"#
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
];

/// Short markers that ordinary words end or start with, as `(rule, prefix, shortest tail)`: the
/// rule is compiled only when the marker starts a word and enough text follows it.
const GUARDED_PREFIXES: &[(usize, &[u8], usize)] = &[
    (5, b"sk-", 20),
    (10, b"eyJ", 26),
    (14, b"hf_", 20),
    (15, b"SG.", 66),
];

/// Reports the start and end of every span of a text to replace, in order.
type Scanner = fn(&str, &mut dyn FnMut(usize, usize));

/// The scanners that need no regex.
const SCANNERS: &[Scanner] = &[
    each_bare_bearer,
    each_yaml_block_secret,
    each_sensitive_assignment,
    each_quoted_key_value,
    each_markup_secret,
    each_header_secret,
    each_flag_secret,
    each_curl_password,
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
        match index {
            AUTH_HEADER_RULE => {
                for captures in compiled.captures_iter(text) {
                    if let (Some(whole), Some(prefix)) = (captures.get(0), captures.get(1)) {
                        spans.push((prefix.end(), whole.end()));
                    }
                }
            }
            URL_PASSWORD_RULE => {
                for captures in compiled.captures_iter(text) {
                    if let (Some(prefix), Some(suffix)) = (captures.get(1), captures.get(2)) {
                        spans.push((prefix.end(), suffix.start()));
                    }
                }
            }
            _ => {
                for found in compiled.find_iter(text) {
                    spans.push((found.start(), found.end()));
                }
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

    fn assert_scanner_matches(
        reference: &Regex,
        inputs: &[String],
        scan: impl Fn(&str, &mut dyn FnMut(usize, usize)),
    ) {
        for input in inputs {
            let expected: Vec<(usize, usize)> = reference
                .captures_iter(input)
                .map(|found| {
                    let value = found.get(1).expect("value group");
                    (value.start(), value.end())
                })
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
            r#"["'][A-Za-z0-9_.-]*{}["']\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))\s*((?:{literal})(?:\s*\+\s*(?:{literal}))*)"#,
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
                &[",", "=>", "]", "] =", "]||=", "] :=", "=", ":", "];"],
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
                &["", ")", ";", ",\n"],
            ],
            20_000,
        );
        assert_scanner_matches(&reference, &inputs, |text, each| {
            each_quoted_key_value(text, each);
        });
    }

    #[test]
    fn markup_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(r"<[A-Za-z0-9_.-]*{}>([^<\n]+)</", key_pattern()))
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
                &["v1", "", "a b", "${env.PW}", "x>y", "line\nnext"],
                &["</password>", "</", "<", "<x/>", "", "</>"],
            ],
            20_000,
        );
        assert_scanner_matches(&reference, &inputs, |text, each| {
            each_markup_secret(text, each);
        });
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
        ] {
            let text = unit.repeat(262_144 / unit.len());
            let started = std::time::Instant::now();
            let _ = secrets(&text);
            let elapsed = started.elapsed();
            assert!(elapsed.as_secs() < 3, "{unit:?} took {elapsed:?}");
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
}
