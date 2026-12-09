// SPDX-License-Identifier: Apache-2.0

//! Shared temporary Git repository helpers for integration tests.

#![allow(dead_code)]

use std::{fs, path::Path, process::Command};

use wherein::{Budget, Files, Selection};

pub fn gather(root: &Path, question: &str, budget: Budget) -> Result<Selection, wherein::Error> {
    wherein::gather(root, Files::Git, question, budget)
}

pub fn git(root: &Path, arguments: &[&str]) {
    let null_config = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "core.autocrlf=false",
        ])
        .args(arguments)
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", null_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("git failed to run");
    assert!(status.success(), "git {arguments:?} failed");
}

pub fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("tempdir");
    git(directory.path(), &["init", "-q"]);
    for (relative, contents) in files {
        let full = directory.path().join(relative);
        fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
        fs::write(full, contents).expect("write");
    }
    directory
}
