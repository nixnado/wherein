// SPDX-License-Identifier: Apache-2.0

//! The `wherein` command: the files of a Git project that a question is about, as text for a
//! language model or as a ranked list.

use std::{
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use wherein::{Budget, Config, Files, Shown};

/// Maximum query bytes read from piped stdin (`wherein -` or piped stdin with no question args).
const MAX_STDIN_QUERY_BYTES: u64 = 64 * 1024;

const USAGE: &str = "\
wherein: find the files of a project that a question is about

Usage: wherein [options] [<question>... | -]

Prints the text to put in front of a language model: a map of the project with what its files
define and, within a budget, the parts of the best-matching files. Files that usually hold
credentials are never read, and credential-shaped values are replaced.

Multi-line prompts, stack traces, or pasted source code can be passed as arguments or piped on
stdin (up to 64 KiB): `pbpaste | wherein --agent` or `wherein --agent - < prompt.txt`.

Options:
  -C, --root <dir>     The project, a Git repository (default: the current folder)
      --config <file>  Explicit TOML config for extra path exclusions and redaction rules
                       (never auto-loaded from inside the target repository)
      --agent          For an agent that reads files itself: the map and the likely places to
                       start, with no file contents
      --list [<n>]     The n best files, best first, with their scores and reasons (default 10)
      --json           Print JSON instead of text
  -h, --help           Print this help
  -V, --version        Print the version

Config file keys (all optional arrays of strings, passed explicitly via --config):
  ignore_paths    = [\"generated/\", \"fixtures/big.json\"]
  ignore_regex    = ['.*_pb2\\.py$', '(^|/)snapshots/']
  redact_literals = [\"INTERNAL_STATIC_KEY\"]
  redact_regex    = ['\\bCORP-[A-Z0-9]{16,}\\b', '(?s)BEGIN_CUSTOM.*?END_CUSTOM']
  allow_redact    = [\"credential: key\", \"AKIAIOSFODNN7EXAMPLE\"]
";

enum Output {
    Context,
    List(usize),
}

struct Arguments {
    root: PathBuf,
    config: Option<PathBuf>,
    budget: Budget,
    output: Output,
    json: bool,
    question: String,
}

fn parse(mut given: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    let mut arguments = Arguments {
        root: PathBuf::from("."),
        config: None,
        budget: Budget::ASK,
        output: Output::Context,
        json: false,
        question: String::new(),
    };
    let mut words = Vec::new();
    let mut given = given.by_ref().peekable();
    while let Some(argument) = given.next() {
        match argument.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("wherein {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "-C" | "--root" => {
                let folder = given.next().ok_or("--root needs a folder")?;
                arguments.root = PathBuf::from(folder);
            }
            "--config" => {
                let file = given.next().ok_or("--config needs a file path")?;
                arguments.config = Some(PathBuf::from(file));
            }
            "--agent" => arguments.budget = Budget::AGENT,
            "--json" => arguments.json = true,
            "--list" => {
                let count = match given.peek().map(|next| next.parse::<usize>()) {
                    Some(Ok(count)) => {
                        given.next();
                        count
                    }
                    _ => 10,
                };
                arguments.output = Output::List(count);
            }
            "--" => words.extend(given.by_ref()),
            option if option.starts_with('-') && option.len() > 1 => {
                return Err(format!("unknown option {option:?}"));
            }
            word => words.push(word.to_owned()),
        }
    }
    let read_stdin =
        words.len() == 1 && words[0] == "-" || (words.is_empty() && !io::stdin().is_terminal());
    if read_stdin {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_STDIN_QUERY_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read stdin: {error}"))?;
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) if error.utf8_error().error_len().is_none() => {
                // Truncated mid-codepoint at the 64 KiB cap; keep the valid UTF-8 prefix.
                let valid = error.utf8_error().valid_up_to();
                let mut raw = error.into_bytes();
                raw.truncate(valid);
                String::from_utf8(raw).expect("valid UTF-8 prefix")
            }
            Err(_) => return Err("stdin prompt must be valid UTF-8".to_owned()),
        };
        if text.trim().is_empty() {
            return Err("no question given".to_owned());
        }
        arguments.question = text;
        return Ok(Some(arguments));
    }
    if words.is_empty() {
        return Err("no question given".to_owned());
    }
    arguments.question = words.join(" ");
    Ok(Some(arguments))
}

fn size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    }
}

fn run(arguments: Arguments) -> Result<(), Box<dyn std::error::Error>> {
    let config = match &arguments.config {
        Some(path) => Config::from_file(path)?,
        None => Config::default(),
    };
    let mut out = io::stdout().lock();
    match arguments.output {
        Output::List(count) => {
            let ranked = wherein::rank_with_config(
                &arguments.root,
                Files::Git,
                &arguments.question,
                &[],
                &config,
            )?;
            let best = &ranked[..count.min(ranked.len())];
            if arguments.json {
                serde_json::to_writer_pretty(&mut out, best)?;
                writeln!(out)?;
            } else {
                for file in best {
                    let reason = file.reason.as_deref().unwrap_or("no match of its own");
                    writeln!(out, "{:8.2}  {}  ({reason})", file.score, file.path)?;
                }
            }
        }
        Output::Context => {
            let selection = wherein::gather_with_config(
                &arguments.root,
                Files::Git,
                &arguments.question,
                &[],
                arguments.budget,
                &config,
            )?;
            if io::stderr().is_terminal() {
                eprintln!("{}", summary(&selection));
            }
            if arguments.json {
                serde_json::to_writer_pretty(&mut out, &selection)?;
                writeln!(out)?;
            } else {
                out.write_all(selection.text().as_bytes())?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

/// What a person sees on the terminal: how much text there is and which files are in it.
fn summary(selection: &wherein::Selection) -> String {
    let attached: Vec<String> = selection
        .attached()
        .iter()
        .map(|file| match file.shown {
            Shown::Whole => format!("{} (whole, {})", file.path, size(file.bytes as u64)),
            Shown::Parts | Shown::Start => format!(
                "{} ({} of {})",
                file.path,
                size(file.bytes as u64),
                size(file.size)
            ),
        })
        .collect();
    format!(
        "wherein: {} files, {} of text{}",
        selection.files().len(),
        size(selection.text().len() as u64),
        if attached.is_empty() {
            String::new()
        } else {
            format!("; attached {}", attached.join(", "))
        }
    )
}

fn main() -> ExitCode {
    let mut given = Vec::new();
    for argument in std::env::args_os().skip(1) {
        match argument.into_string() {
            Ok(argument) => given.push(argument),
            Err(_) => {
                eprintln!("wherein: arguments must be valid UTF-8");
                return ExitCode::from(2);
            }
        }
    }
    match parse(given.into_iter()) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(arguments)) => match run(arguments) {
            Ok(()) => ExitCode::SUCCESS,
            // A reader that stopped early, as `head` does, is not an error.
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
            {
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("wherein: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("wherein: {error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
