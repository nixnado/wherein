// SPDX-License-Identifier: Apache-2.0

//! Which files of a project a question is about, and what of them to put in front of a language
//! model, in well under a second for a project of thousands of files and with no index to build
//! or keep.
//!
//! [`rank`] orders a project's files for a question. [`gather`] builds the text for a model: a map
//! of the files with what they define, the likely places to start and, for a model that cannot
//! read files itself, the parts of the best files that match. Every file in it is there for a
//! stated reason, and the lines left out of a file are marked with their numbers. For multi-turn
//! agent harnesses that ask many questions against the same repository, [`Workspace`] keeps a
//! compact, stat-validated index in memory so unchanged files are never re-opened.
//!
//! # How files are found
//!
//! The idea follows Aider's repository map. Definitions are found per file with line patterns
//! instead of a parser, so it is approximate and works the same for any language. Files that use
//! another file's definitions are linked to it. Each file is scored on four kinds of evidence:
//! being named in the question, a path or a definition that matches a word of it, and its text,
//! scored with BM25 over whole identifiers and their parts (`tax_cents`, `tax`, `cents`). Linked
//! files then gain a little. Only a file with evidence of its own is ever shown.
//!
//! Files are read and indexed on several threads. The index keeps what ranking needs of each file
//! (counts of the question's words, fingerprints of the names it defines and uses, and which words
//! its path and definitions match) and never its text, so a large project costs little memory. The
//! few files that are shown are read again.
//!
//! # What is never read or sent
//!
//! - Files that are likely to hold credentials ([`credential_like`]), lock files and dependency
//!   folders are neither read nor listed.
//! - A file is read only if it is a regular file inside the project: never a link, a device or a
//!   pipe, and never through a folder that leads out of the project.
//! - A file over 256 KiB is listed without reading its contents; a binary file containing a NUL
//!   byte is skipped (neither listed nor read).
//! - Values that look like credentials are replaced in everything that is shown ([`redact`]).
//!
//! Nothing here sends anything anywhere. The caller decides what to do with the text, and should
//! show a person what it holds first.
//!
//! # Example
//!
//! ```no_run
//! use std::path::Path;
//!
//! let root = Path::new(".");
//! let question = "where are refunds rounded";
//! let selection = wherein::gather(root, wherein::Files::Git, question, wherein::Budget::ASK)?;
//! let prompt = format!("{}\n\nWhere are refunds rounded?", selection.text());
//! # Ok::<(), wherein::Error>(())
//! ```

#![warn(missing_docs)]

mod config;
mod context;
mod definitions;
mod excerpt;
mod files;
mod git;
mod index;
mod inv_index;
mod rank;
mod read;
pub mod redact;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod stdio;
#[cfg(all(feature = "cli", unix))]
mod watch;
mod workspace;

use std::{fmt, fs, path::Path};

pub use config::{Config, ConfigError};
pub use excerpt::Shown;
pub use files::{credential_like, project_files};
pub use git::git_files;
pub use rank::has_link;
pub use read::open_read;
pub use workspace::Workspace;

/// How much of a project may be put in front of a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// The map: the paths, outlines and likely places to start.
    pub map: usize,
    /// The contents of all attached files together.
    pub files: usize,
    /// The contents of one attached file.
    pub per_file: usize,
    /// How many files are attached, at most.
    pub attached: usize,
}

impl Budget {
    /// A model with no tools: the map and the best-matching files, so the answer can name real
    /// lines.
    pub const ASK: Self = Self {
        map: 4 * 1024,
        files: 10 * 1024,
        per_file: 6 * 1024,
        attached: 3,
    };
    /// An agent reads files itself; it only needs to know where to look.
    pub const AGENT: Self = Self {
        map: 3 * 1024,
        files: 0,
        per_file: 0,
        attached: 0,
    };
}

/// A file whose contents are part of the text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Attached {
    /// The file's path relative to the project, with `/` between folders.
    pub path: String,
    /// What is sent of it, in bytes.
    pub bytes: usize,
    /// The file's size on disk.
    pub size: u64,
    /// Whether the whole file is shown or only parts of it.
    pub shown: Shown,
}

/// A likely place to start, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Seed {
    /// The file's path relative to the project.
    pub path: String,
    /// What in the file matches the question, such as `defines refund_total`.
    pub reason: String,
}

/// One file of [`rank`]'s order.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Ranked {
    /// The file's path relative to the project.
    pub path: String,
    /// How well the file matches. Only the order means something: scores are not comparable
    /// between questions or projects.
    pub score: f64,
    /// Why the file matches on its own; none when it is only near files that do.
    pub reason: Option<String>,
}

/// The ranked files of a project together with how many eligible files were omitted past the
/// 250,000-file indexing cap.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct RankReport {
    /// All indexed files ordered best first.
    pub files: Vec<Ranked>,
    /// How many eligible project files were skipped because the repository exceeded the 250,000-file
    /// indexing cap. Zero when every eligible file was indexed.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "is_zero"))]
    pub omitted_files: usize,
}

/// What [`gather`] puts together for a model.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Selection {
    text: String,
    map_bytes: usize,
    attached: Vec<Attached>,
    files: Vec<String>,
    seeds: Vec<Seed>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "is_zero"))]
    omitted_files: usize,
}

#[cfg(feature = "serde")]
fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl Selection {
    pub(crate) fn from_parts(
        text: String,
        map_bytes: usize,
        attached: Vec<Attached>,
        files: Vec<String>,
        seeds: Vec<Seed>,
        omitted_files: usize,
    ) -> Self {
        Self {
            text,
            map_bytes,
            attached,
            files,
            seeds,
            omitted_files,
        }
    }

    /// The text to put in front of the model. Empty when the project has no files.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The size of the map, the part of the text before the attached files.
    pub fn map_bytes(&self) -> usize {
        self.map_bytes
    }

    /// The files whose contents are in the text, in the order they appear.
    pub fn attached(&self) -> &[Attached] {
        &self.attached
    }

    /// Every file of the project the map knows of, sorted.
    pub fn files(&self) -> &[String] {
        &self.files
    }

    /// The likely places to start, best first. Only an agent's text names them.
    pub fn seeds(&self) -> &[Seed] {
        &self.seeds
    }

    /// How many eligible project files were skipped because the repository exceeded the 250,000-file
    /// indexing cap. Zero when every eligible file was indexed.
    pub fn omitted_files(&self) -> usize {
        self.omitted_files
    }
}

/// Why a project could not be looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The project folder does not exist or cannot be opened.
    Root,
    /// No `git` program was found.
    GitUnavailable,
    /// The folder is not inside a Git repository, or Git could not list it.
    NotARepository,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Root => "the project folder cannot be opened",
            Self::GitUnavailable => "git was not found",
            Self::NotARepository => "the folder is not a Git repository",
        })
    }
}

impl std::error::Error for Error {}

/// Which files of a project to look at. Either way they go through [`project_files`] first, so
/// files likely to hold credentials are never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Files {
    /// The files Git would let a person see: tracked ones, and untracked ones it does not ignore.
    /// The project must be in a Git repository. The tracked files are read from Git's index and
    /// indexed while Git is still looking for untracked ones, which is faster than
    /// [`git_files`] followed by [`Files::Listed`].
    Git,
    /// These paths, relative to the project, from a caller's own listing.
    Listed(Vec<String>),
}

/// The text for a model about `question`, within `budget`, from `files` of the project at `root`.
pub fn gather(
    root: &Path,
    files: Files,
    question: &str,
    budget: Budget,
) -> Result<Selection, Error> {
    gather_focused(root, files, question, &[], budget)
}

/// Like [`gather`], prioritizing files inside `focus` (project-relative file or folder paths) and
/// the files linked to them by shared definitions.
pub fn gather_focused(
    root: &Path,
    files: Files,
    question: &str,
    focus: &[String],
    budget: Budget,
) -> Result<Selection, Error> {
    gather_with_config(root, files, question, focus, budget, &Config::default())
}

/// Like [`gather_focused`], applying explicit user-supplied [`Config`] path exclusions and
/// redaction rules. Configuration is never loaded automatically from inside `root`.
pub fn gather_with_config(
    root: &Path,
    files: Files,
    question: &str,
    focus: &[String],
    budget: Budget,
    config: &Config,
) -> Result<Selection, Error> {
    let root = fs::canonicalize(root).map_err(|_| Error::Root)?;
    let (query, sources, omitted_files) = index::load_with_config(&root, files, question, config)?;
    Ok(context::build_with_config(
        &root,
        &query,
        &sources,
        focus,
        budget,
        config,
        omitted_files,
    ))
}

/// The files of the project at `root` ordered by how well they match `question`, best first.
pub fn rank(root: &Path, files: Files, question: &str) -> Result<Vec<Ranked>, Error> {
    rank_focused(root, files, question, &[])
}

/// Like [`rank`], prioritizing files inside `focus` and the files linked to them.
pub fn rank_focused(
    root: &Path,
    files: Files,
    question: &str,
    focus: &[String],
) -> Result<Vec<Ranked>, Error> {
    rank_with_config(root, files, question, focus, &Config::default())
}

/// Like [`rank_focused`], applying explicit user-supplied [`Config`] path exclusions and redaction
/// rules. Configuration is never loaded automatically from inside `root`.
pub fn rank_with_config(
    root: &Path,
    files: Files,
    question: &str,
    focus: &[String],
    config: &Config,
) -> Result<Vec<Ranked>, Error> {
    Ok(rank_report_with_config(root, files, question, focus, config)?.files)
}

/// Like [`rank_with_config`], returning a [`RankReport`] that also includes how many eligible
/// project files were omitted past the 250,000-file indexing cap.
pub fn rank_report_with_config(
    root: &Path,
    files: Files,
    question: &str,
    focus: &[String],
    config: &Config,
) -> Result<RankReport, Error> {
    let root = fs::canonicalize(root).map_err(|_| Error::Root)?;
    let (query, sources, omitted_files) = index::load_with_config(&root, files, question, config)?;
    let ranking = rank::rank_with_focus(&sources, &query, focus);
    let files = ranking
        .order(&sources)
        .into_iter()
        .map(|index| Ranked {
            path: sources[index].path.clone(),
            score: ranking.rank[index],
            reason: ranking.reason[index]
                .as_ref()
                .map(|why| why.describe_with(config)),
        })
        .collect();
    Ok(RankReport {
        files,
        omitted_files,
    })
}
