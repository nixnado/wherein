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
    each_bare_bearer, each_markup_secret, each_quoted_key_value, each_sensitive_assignment,
    may_match_auth_header, may_match_twilio_sk, may_match_url_password, may_match_word_prefix,
    may_match_xox, redact_bare_bearer, redact_sensitive_assignments, replace_spans,
};

pub(crate) const MARK: &str = "[redacted]";
const MARK_KEEP_1: &str = "${1}[redacted]";
const MARK_KEEP_2: &str = "${1}[redacted]${2}";

const PATTERNS: &[&str] = &[
    // 0: A private key, through its end line or, for output that was cut off, to the end.
    // Non-greedy `*?` ensures two private keys in one file do not swallow code between them.
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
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
    r#"(?i)((?-u:\b)authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+)[^\s"']+"#,
    // 12: A password in a URL, keeping the user and host.
    r"(?i)((?-u:\b[a-z][a-z0-9+.-]*)://[^\s/:@]+:)[^\s/@]+(@)",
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
    // 30: A bare `Bearer <token>` outside an `Authorization:` header. The zero-regex scanner
    // `each_bare_bearer` also skips all-lowercase English words (e.g. `bearer responsibilities`).
    r#"(?i)((?-u:\b)bearer[ \t]+)[A-Za-z0-9._~+/=-]{16,}"#,
    // 31: A value assigned to a name that ends in a sensitive word (`KEY`: snake, kebab, dotted,
    // camelCase or PascalCase), as in an environment dump,
    // connection string, or config file. `max_tokens: 4096` does not end in one, so it is left
    // alone. The scanner in `each_sensitive_assignment` also skips obvious code syntax (type
    // annotations, function calls, comparison operators, and inline prose) so ordinary source code
    // is not mangled.
    r#"((?:(?i-u:\b(?:[a-z0-9]+[_.-])*(?:secret|token|password|passwd|passphrase|pwd|db[_-]?pass|(?:api|access|account|private|secret|signing|encryption|master|session|auth|client|hmac|webhook|app)[_-]?key|secret[_-]?key[_-]?base|credentials?))|(?-u:[A-Za-z0-9])(?:S(?i-u:ecret|ecret[_-]?key|ecret[_-]?key[_-]?base|igning[_-]?key|ession[_-]?key)|T(?i-u:oken)|P(?i-u:assword|asswd|assphrase|wd|rivate[_-]?key)|D(?i-u:b[_-]?pass)|A(?i-u:pi[_-]?key|ccess[_-]?key|ccount[_-]?key|uth[_-]?key|pp[_-]?key)|E(?i-u:ncryption[_-]?key)|M(?i-u:aster[_-]?key)|C(?i-u:lient[_-]?key|redentials?)|H(?i-u:mac[_-]?key)|W(?i-u:ebhook[_-]?key)))["']?\s*[=:]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s"';]+)"#,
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
];

static PREFILTER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new(PREFILTER_NEEDLES.iter().map(|&(needle, _)| needle))
        .expect("fixed literal prefilter needles")
});

#[inline]
fn rule(index: usize) -> &'static Regex {
    LAZY_RULES[index].get_or_init(|| Regex::new(PATTERNS[index]).expect("a fixed pattern"))
}

/// Returns a bitmask of fixed-shape rules (`0..FIXED_RULE_COUNT`) whose mandatory literal marker
/// appears in `bytes`. If bit `i` is `0`, `PATTERNS[i]` is guaranteed not to match `bytes`.
fn candidate_rules(bytes: &[u8]) -> u64 {
    let mut mask = 0u64;
    for found in PREFILTER.find_iter(bytes) {
        mask |= 1u64 << PREFILTER_NEEDLES[found.pattern().as_usize()].1;
    }
    if (mask & (1u64 << 5)) != 0 && !may_match_word_prefix(bytes, b"sk-", 20) {
        mask &= !(1u64 << 5);
    }
    if (mask & (1u64 << 6)) != 0 && !may_match_xox(bytes) {
        mask &= !(1u64 << 6);
    }
    if (mask & (1u64 << 10)) != 0 && !may_match_word_prefix(bytes, b"eyJ", 26) {
        mask &= !(1u64 << 10);
    }
    if (mask & (1u64 << 14)) != 0 && !may_match_word_prefix(bytes, b"hf_", 20) {
        mask &= !(1u64 << 14);
    }
    if (mask & (1u64 << 15)) != 0 && !may_match_word_prefix(bytes, b"SG.", 66) {
        mask &= !(1u64 << 15);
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
    each_bare_bearer(text, |val_start, val_end| {
        spans.push((val_start, val_end));
    });
    each_sensitive_assignment(text, |val_start, val_end| {
        spans.push((val_start, val_end));
    });
    each_quoted_key_value(text, |val_start, val_end| {
        spans.push((val_start, val_end));
    });
    each_markup_secret(text, |val_start, val_end| {
        spans.push((val_start, val_end));
    });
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
    if let Cow::Owned(changed) = redact_bare_bearer(&current) {
        current = Cow::Owned(changed);
    }
    if let Cow::Owned(changed) = redact_sensitive_assignments(&current) {
        current = Cow::Owned(changed);
    }
    if let Cow::Owned(changed) = replace_spans(&current, |text, each| {
        each_quoted_key_value(text, each);
    }) {
        current = Cow::Owned(changed);
    }
    if let Cow::Owned(changed) = replace_spans(&current, |text, each| {
        each_markup_secret(text, each);
    }) {
        current = Cow::Owned(changed);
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
        let quotes = ["", "\"", "'"];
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
            .find(r#"["']?\s*[=:]"#)
            .expect("key ends before the separator");
        format!("(?:{}", &assignment[start..end])
    }

    #[test]
    fn quoted_key_scanner_matches_reference_regex_on_random_inputs() {
        let reference = Regex::new(&format!(
            r#"["'][A-Za-z0-9_.-]*{}["']\s*(?:,|=>|\]\s*(?:\|\|=|:=|=))\s*("[^"\n]*"|'[^'\n]*')"#,
            key_pattern()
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
}
