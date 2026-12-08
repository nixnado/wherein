// SPDX-License-Identifier: Apache-2.0

//! Which files of a project there are to look at, and which of them are never read.

use std::borrow::Cow;

/// The most files a project's map knows of.
pub(crate) const MAX_LISTED: usize = 5_000;

#[inline]
fn ascii_lower(path: &str) -> Cow<'_, str> {
    if path.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(path.to_ascii_lowercase())
    } else {
        Cow::Borrowed(path)
    }
}

/// Whether a file is likely to hold a credential or is only a generated lock or store. Such a
/// file is neither read nor listed.
pub(crate) fn private(path: &str) -> bool {
    let lower = ascii_lower(path);
    private_lower(&lower)
}

/// Whether a path is likely to hold a credential: key and secret folders, files and extensions.
pub fn credential_like(path: &str) -> bool {
    let lower = ascii_lower(path);
    credential_like_lower(&lower)
}

#[inline]
fn is_credential_dir(part: &str) -> bool {
    matches!(
        part,
        ".ssh"
            | ".aws"
            | ".gnupg"
            | ".kube"
            | ".docker"
            | ".terraform"
            | ".azure"
            | ".oci"
            | "gcloud"
            | ".password-store"
    )
}

#[inline]
fn is_credential_name(name: &str) -> bool {
    if name.starts_with(".env")
        || name.starts_with("id_rsa")
        || name.starts_with("id_dsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
    {
        return true;
    }
    if matches!(
        name,
        ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "credentials.json"
            | ".pgpass"
            | ".my.cnf"
            | ".s3cfg"
            | ".boto"
            | ".vault-token"
            | ".dockercfg"
            | ".yarnrc.yml"
            | "auth.json"
            | "kubeconfig"
    ) {
        return true;
    }
    if let Some((_, ext)) = name.rsplit_once('.')
        && matches!(
            ext,
            "pem"
                | "key"
                | "p12"
                | "pfx"
                | "age"
                | "gpg"
                | "asc"
                | "kdbx"
                | "keystore"
                | "jks"
                | "tfstate"
                | "tfvars"
                | "ppk"
                | "p8"
                | "keychain"
                | "keychain-db"
                | "ovpn"
        )
    {
        return true;
    }
    name.contains("secret")
        || name.contains("credential")
        || name.contains("password")
        || name.contains("passwd")
}

#[inline]
fn is_generated_dir(part: &str) -> bool {
    matches!(
        part,
        "node_modules"
            | "bower_components"
            | ".pnpm-store"
            | "target"
            | "dist"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".tox"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".eggs"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".turbo"
            | ".parcel-cache"
            | ".angular"
            | ".cache"
            | ".gradle"
            | ".dart_tool"
            | "deriveddata"
            | "coverage"
            | ".nyc_output"
    )
}

#[inline]
fn is_generated_name(name: &str) -> bool {
    if let Some((_, ext)) = name.rsplit_once('.') {
        match ext {
            "sqlite" | "sqlite3" | "db" | "lock" | "pyc" | "pyo" | "class" | "wasm" => {
                return true;
            }
            "js" => return name.ends_with(".min.js"),
            "css" => return name.ends_with(".min.css"),
            "map" => return name.ends_with(".js.map") || name.ends_with(".css.map"),
            "json" => return name.ends_with("-lock.json"),
            "yaml" => return name.ends_with("-lock.yaml"),
            _ => {}
        }
    }
    false
}

fn credential_like_lower(lower: &str) -> bool {
    let name = lower.rsplit_once('/').map_or(lower, |(_, file)| file);
    if is_credential_name(name) {
        return true;
    }
    lower.split('/').any(is_credential_dir)
}

fn private_lower(lower: &str) -> bool {
    let (dir, name) = lower.rsplit_once('/').unwrap_or(("", lower));
    if is_generated_name(name) || is_credential_name(name) {
        return true;
    }
    if is_credential_dir(name) {
        return true;
    }
    !dir.is_empty()
        && dir
            .split('/')
            .any(|part| is_generated_dir(part) || is_credential_dir(part))
}

/// Whether a path is a plain path inside the project: relative, with no control characters
/// (newlines, NUL, ANSI escapes), no `..`, `.` or empty part, and nothing inside a `.git` folder.
fn plain(path: &str) -> bool {
    !path.starts_with('/')
        && !path.chars().any(char::is_control)
        && (!cfg!(windows) || !path.contains(['\\', ':']))
        && path
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && !part.eq_ignore_ascii_case(".git"))
}

/// The files of a project that may be looked at, out of `paths`: plain relative paths that are
/// not [`credential_like`], lock files or dependency folders, sorted, once each, and at most
/// 5,000 of them.
pub fn project_files(paths: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut files: Vec<String> = paths
        .into_iter()
        .filter(|path| plain(path) && !private(path))
        .collect();
    if !files.is_sorted() {
        files.sort_unstable();
    }
    files.dedup();
    files.truncate(MAX_LISTED);
    files
}

/// Like [`project_files`], also excluding any paths matched by `config` before truncating to
/// [`MAX_LISTED`]. Built-in credential and noise filters always run first and cannot be bypassed.
pub(crate) fn project_files_with_config(
    paths: impl IntoIterator<Item = String>,
    config: &crate::Config,
) -> Vec<String> {
    if !config.has_path_filters() {
        return project_files(paths);
    }
    let mut files: Vec<String> = paths
        .into_iter()
        .filter(|path| plain(path) && !private(path) && !config.ignores_path(path))
        .collect();
    if !files.is_sorted() {
        files.sort_unstable();
    }
    files.dedup();
    files.truncate(MAX_LISTED);
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_of_credential_file_is_recognised() {
        for secret in [
            ".env",
            ".env.production",
            "deploy/id_rsa",
            "certs/server.pem",
            ".pgpass",
            "home/.my.cnf",
            ".s3cfg",
            "x/.boto",
            ".vault-token",
            ".dockercfg",
            ".yarnrc.yml",
            "php/auth.json",
            "kubeconfig",
            ".azure/accessTokens.json",
            ".oci/config",
            "a/gcloud/credentials.db",
            ".password-store/mail.gpg",
            "id_dsa",
            "infra/prod.tfvars",
            "keys/deploy.ppk",
            "AuthKey_ABC.p8",
            "Library/login.keychain-db",
            "vpn/work.ovpn",
            "Keys/ID_DSA",
        ] {
            assert!(credential_like(secret), "{secret}");
        }
        for ordinary in [
            "src/main.rs",
            "docs/auth.md",
            "gcloud.md",
            "my.cnf.example",
            "p8.txt",
        ] {
            assert!(!credential_like(ordinary), "{ordinary}");
        }
    }

    #[test]
    fn only_plain_paths_of_files_worth_reading_are_kept_sorted_and_once() {
        let given = [
            "src/b.rs",
            "src/a.rs",
            "src/a.rs",
            "/etc/passwd",
            "../outside.rs",
            "src/./a.rs",
            ".git/config",
            "sub/.GIT/HEAD",
            "a//b.rs",
            "src/evil\n<<<END FILE>>>.rs",
            "src/ansi\x1b[31m.rs",
            "src/nul\0.rs",
            "src/cr\r.rs",
            ".env",
            "Cargo.lock",
            "web/node_modules/x/index.js",
            "target/debug/build/out.rs",
            "crates/sub/target/release/app.d",
            "web/dist/app.js",
            ".venv/lib/python3.12/site.py",
            "api/__pycache__/main.cpython-312.pyc",
            "web/.next/static/chunks/main.js",
            "app/.gradle/caches/foo.txt",
            "coverage/lcov.info",
            "web/bundle.min.js",
            "web/bundle.js.map",
            "web/style.min.css",
            "pkg/module.wasm",
            // Real source files whose names resemble ignored directory names must stay.
            "src/target.rs",
            "src/dist.ts",
            "src/coverage.go",
            "target",
        ];
        assert_eq!(
            project_files(given.map(str::to_owned)),
            [
                "src/a.rs",
                "src/b.rs",
                "src/coverage.go",
                "src/dist.ts",
                "src/target.rs",
                "target",
            ]
        );
    }
}
