// SPDX-License-Identifier: Apache-2.0

//! The `wherein` command: the files of a Git project that a question is about, as text for a
//! language model or as a ranked list.

use std::{
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use wherein::{Budget, Config, Files, Shown};

/// Maximum query bytes kept in memory from piped stdin (32 KiB head + 32 KiB tail when longer).
const MAX_STDIN_QUERY_BYTES: usize = 64 * 1024;
/// Maximum total stdin bytes drained before stopping so an infinite stream (e.g. `yes`) cannot
/// hang, while still reaching the true end of large build/test logs in bounded 64 KiB memory.
const MAX_STDIN_SCAN_BYTES: usize = 64 * 1024 * 1024;

const USAGE: &str = "\
wherein: find the files of a project that a question is about

Usage: wherein [options] [<question>... | -]
       wherein serve --stdio [-C|--root <dir>] [--config <file>]

Prints the text to put in front of a language model: a map of the project with what its files
define and, within a budget, the parts of the best-matching files. Files that usually hold
credentials are never read, and credential-shaped values are replaced.

In `serve --stdio` mode, wherein runs a foreground persistent NDJSON session over stdin/stdout
for agent harnesses (zero disk writes, zero background daemon, bounded in-memory inverted index
with inline kqueue/inotify watching on macOS/Linux). Passing `-C`/`--root <dir>` pins the session
to that single repository root (defaulting requests that omit `root` and rejecting other roots).

Multi-line prompts, stack traces, or pasted source code can be passed as arguments or piped on
stdin (retaining up to 64 KiB: the full input, or 32 KiB head + 32 KiB tail of longer logs,
draining up to 64 MiB and decoding non-UTF-8 bytes lossily):
`pbpaste | wherein --agent`, `cargo test 2>&1 | wherein --list`, or `wherein - < prompt.txt`.
When no question arguments are given and stdin is not a terminal, wherein reads stdin until EOF.

Options:
  -C, --root <dir>     The project, a Git repository (default: the current folder)
      --config <file>  Explicit TOML config for extra path exclusions and redaction rules
                       (never auto-loaded from inside the target repository)
      --agent          For an agent that reads files itself: the map and the likely places to
                       start, with no file contents
      --list[=<n>]     The n best files, best first, with their scores and reasons (default 10;
                       also accepts `-n <n>`, or `--list <n>` for counts 1..=100)
  -n, --limit <n>      Number of files to show in --list mode (implies --list)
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
    let mut saw_agent = false;
    let mut saw_list = false;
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
            "--agent" => {
                saw_agent = true;
                arguments.budget = Budget::AGENT;
            }
            "--json" => arguments.json = true,
            "--list" => {
                // Only treat a bare following number as the list count when in 1..=100 so queries
                // like `wherein --list 404 error handling` or `wherein --list 8080 port` do not
                // swallow status codes or ports as the limit. Use `--list=<n>` or `-n <n>` for any
                // explicit count.
                let count = match given.peek().map(|next| next.parse::<usize>()) {
                    Some(Ok(count @ 1..=100)) => {
                        given.next();
                        count
                    }
                    _ => 10,
                };
                saw_list = true;
                arguments.output = Output::List(count);
            }
            "-n" | "--limit" => {
                let raw = given.next().ok_or("--limit needs a number")?;
                saw_list = true;
                arguments.output = Output::List(parse_count("--limit", &raw)?);
            }
            "--" => words.extend(given.by_ref()),
            option if option.starts_with('-') && option.len() > 1 => match option.split_once('=') {
                Some(("--root", folder)) if !folder.is_empty() => {
                    arguments.root = PathBuf::from(folder);
                }
                Some(("--config", file)) if !file.is_empty() => {
                    arguments.config = Some(PathBuf::from(file));
                }
                Some((name @ ("--root" | "--config"), _)) => {
                    return Err(format!("{name} needs a value"));
                }
                Some((name @ ("--list" | "--limit"), raw)) => {
                    saw_list = true;
                    arguments.output = Output::List(parse_count(name, raw)?);
                }
                _ => return Err(format!("unknown option {option:?}")),
            },
            word => words.push(word.to_owned()),
        }
    }
    if saw_agent && saw_list {
        return Err("--agent cannot be combined with --list or --limit".to_owned());
    }
    if words.iter().all(|word| word.trim().is_empty()) && !words.is_empty() {
        return Err("no question given".to_owned());
    }
    let read_stdin =
        words.len() == 1 && words[0] == "-" || (words.is_empty() && !io::stdin().is_terminal());
    if read_stdin {
        let (text, hit_scan_cap) = read_stdin_head_tail(&mut io::stdin().lock())?;
        if hit_scan_cap {
            eprintln!(
                "wherein: warning: stdin exceeded 64 MiB; kept first 32 KiB and bytes up to 64 MiB"
            );
        }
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

/// The number of files given to `option`.
fn parse_count(option: &str, raw: &str) -> Result<usize, String> {
    match raw.parse() {
        Ok(0) => Err(format!("{option} count must be at least 1")),
        Ok(count) => Ok(count),
        Err(_) => Err(format!("invalid {option} count {raw:?}")),
    }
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
            let report = wherein::rank_report_with_config(
                &arguments.root,
                Files::Git,
                &arguments.question,
                &[],
                &config,
            )?;
            if report.omitted_files > 0 {
                eprintln!(
                    "wherein: warning: {} files past the indexing cap were not indexed",
                    report.omitted_files
                );
            }
            let best: Vec<_> = report
                .files
                .into_iter()
                .filter(|file| file.score > 0.0)
                .take(count)
                .collect();
            if arguments.json {
                serde_json::to_writer_pretty(&mut out, &best)?;
                writeln!(out)?;
            } else {
                for file in &best {
                    let reason = file.reason.as_deref().unwrap_or("linked to matching files");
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
            if selection.omitted_files() > 0 {
                eprintln!(
                    "wherein: warning: {} files past the indexing cap were not indexed",
                    selection.omitted_files()
                );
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

#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    root: Option<PathBuf>,
    config_path: Option<PathBuf>,
}

fn parse_serve(args: &[String]) -> Result<Option<ServeArgs>, String> {
    let mut stdio = false;
    let mut root: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "--stdio" => stdio = true,
            "-C" | "--root" => {
                let Some(val) = iter.next() else {
                    return Err("--root expects a directory".to_owned());
                };
                root = Some(PathBuf::from(val));
            }
            "--config" => {
                let Some(val) = iter.next() else {
                    return Err("--config expects a file path".to_owned());
                };
                config_path = Some(PathBuf::from(val));
            }
            other => {
                if let Some(val) = other.strip_prefix("--root=") {
                    if val.is_empty() {
                        return Err("--root expects a directory".to_owned());
                    }
                    root = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--config=") {
                    if val.is_empty() {
                        return Err("--config expects a file path".to_owned());
                    }
                    config_path = Some(PathBuf::from(val));
                } else {
                    return Err(format!("unknown serve option {other}"));
                }
            }
        }
    }
    if !stdio {
        return Err("serve requires --stdio".to_owned());
    }
    Ok(Some(ServeArgs { root, config_path }))
}

fn run_serve(args: ServeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let config = match args.config_path {
        Some(path) => Config::from_file(&path)?,
        None => Config::default(),
    };
    wherein::stdio::serve(config, args.root)
}

fn is_serve_invocation(given: &[String]) -> bool {
    if given.len() < 2 || given[0] != "serve" {
        return false;
    }
    if given.len() == 2 && matches!(given[1].as_str(), "-h" | "--help") {
        return true;
    }
    let mut skip_next = false;
    for arg in &given[1..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            return false;
        }
        if arg == "--stdio" {
            return true;
        }
        if matches!(arg.as_str(), "-C" | "--root" | "--config") {
            skip_next = true;
        }
    }
    false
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
    if is_serve_invocation(&given) {
        return match parse_serve(&given[1..]) {
            Ok(None) => ExitCode::SUCCESS,
            Ok(Some(serve_args)) => match run_serve(serve_args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) if is_broken_pipe(error.as_ref()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("wherein: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("wherein: {error}\n\n{USAGE}");
                ExitCode::from(2)
            }
        };
    }
    match parse(given.into_iter()) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(arguments)) => match run(arguments) {
            Ok(()) => ExitCode::SUCCESS,
            // A reader that stopped early, as `head` does, is not an error (including when
            // `serde_json` wraps the `BrokenPipe` `io::Error` in `serde_json::Error`).
            Err(error) if is_broken_pipe(error.as_ref()) => ExitCode::SUCCESS,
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

fn is_broken_pipe(error: &(dyn std::error::Error + 'static)) -> bool {
    if error
        .downcast_ref::<io::Error>()
        .is_some_and(|io_err| io_err.kind() == io::ErrorKind::BrokenPipe)
    {
        return true;
    }
    error
        .downcast_ref::<serde_json::Error>()
        .and_then(serde_json::Error::io_error_kind)
        == Some(io::ErrorKind::BrokenPipe)
}

/// Reads up to [`MAX_STDIN_SCAN_BYTES`] from `reader`, keeping the entire stream when
/// `<= MAX_STDIN_QUERY_BYTES` (64 KiB) or keeping the first 32 KiB + last 32 KiB (in bounded
/// memory) so failures at the end of long build/test logs are preserved. Returns `(text,
/// hit_scan_cap)` where `hit_scan_cap` is true when more bytes remained past 64 MiB.
fn read_stdin_head_tail(reader: &mut impl Read) -> Result<(String, bool), String> {
    let half = MAX_STDIN_QUERY_BYTES / 2;
    let mut head: Vec<u8> = Vec::new();
    let mut tail: Vec<u8> = Vec::new();
    let mut tail_pos = 0usize;
    let mut tail_wrapped = false;
    let mut total_read = 0usize;
    let mut hit_scan_cap = false;
    let mut buf = [0u8; 8192];

    loop {
        let want = if total_read < MAX_STDIN_SCAN_BYTES {
            buf.len().min(MAX_STDIN_SCAN_BYTES - total_read)
        } else {
            // Probe one byte past the scan cap to know whether the stream was truncated.
            let n = reader
                .read(&mut buf[..1])
                .map_err(|error| format!("cannot read stdin: {error}"))?;
            hit_scan_cap = n > 0;
            break;
        };
        let n = reader
            .read(&mut buf[..want])
            .map_err(|error| format!("cannot read stdin: {error}"))?;
        if n == 0 {
            break;
        }
        total_read += n;
        let mut slice = &buf[..n];
        if head.len() < half {
            let take = slice.len().min(half - head.len());
            head.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
        }
        if !slice.is_empty() {
            if tail.len() < half {
                let take = slice.len().min(half - tail.len());
                tail.extend_from_slice(&slice[..take]);
                slice = &slice[take..];
                tail_pos = tail.len() % half;
            }
            if !slice.is_empty() {
                tail_wrapped = true;
                if slice.len() >= half {
                    tail.copy_from_slice(&slice[slice.len() - half..]);
                    tail_pos = 0;
                } else {
                    let first = slice.len().min(half - tail_pos);
                    tail[tail_pos..tail_pos + first].copy_from_slice(&slice[..first]);
                    let rem = slice.len() - first;
                    if rem > 0 {
                        tail[..rem].copy_from_slice(&slice[first..]);
                    }
                    tail_pos = (tail_pos + slice.len()) % half;
                }
            }
        }
    }

    if !tail_wrapped {
        head.extend_from_slice(&tail);
        return Ok((decode_utf8_lossy_trimmed(head, false), hit_scan_cap));
    }

    let head_str = decode_utf8_lossy_trimmed(head, false);
    let mut ordered_tail = Vec::with_capacity(half);
    ordered_tail.extend_from_slice(&tail[tail_pos..]);
    ordered_tail.extend_from_slice(&tail[..tail_pos]);
    let tail_str = decode_utf8_lossy_trimmed(ordered_tail, true);
    Ok((format!("{head_str}\n{tail_str}"), hit_scan_cap))
}

/// Decodes piped stdin lossily so binary/non-UTF-8 bytes in build or test logs never abort a run,
/// while trimming incomplete multi-byte codepoints created by our own 32 KiB head/tail slice cuts.
fn decode_utf8_lossy_trimmed(bytes: Vec<u8>, trim_leading: bool) -> String {
    let mut start = 0usize;
    if trim_leading {
        while start < bytes.len() && start < 3 && (bytes[start] & 0xC0) == 0x80 {
            start += 1;
        }
    }
    let slice = &bytes[start..];
    // Trim a trailing incomplete UTF-8 sequence (at most 3 bytes) caused by slicing mid-codepoint.
    let mut end = slice.len();
    let check_from = end.saturating_sub(3);
    if let Err(err) = std::str::from_utf8(&slice[check_from..end])
        && err.error_len().is_none()
    {
        end = check_from + err.valid_up_to();
    }
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_does_not_swallow_http_status_codes_as_count() {
        let parsed = parse(
            ["--list", "404", "error", "handling"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("parse")
        .expect("args");
        assert!(matches!(parsed.output, Output::List(10)));
        assert_eq!(parsed.question, "404 error handling");

        let explicit = parse(
            ["--list=404", "error", "handling"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("parse")
        .expect("args");
        assert!(matches!(explicit.output, Output::List(404)));
        assert_eq!(explicit.question, "error handling");

        let short_limit = parse(
            ["-n", "250", "error", "handling"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("parse")
        .expect("args");
        assert!(matches!(short_limit.output, Output::List(250)));
        assert_eq!(short_limit.question, "error handling");

        let small = parse(
            ["--list", "5", "error", "handling"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("parse")
        .expect("args");
        assert!(matches!(small.output, Output::List(5)));
        assert_eq!(small.question, "error handling");
    }

    #[test]
    fn stdin_head_tail_preserves_panic_at_end_of_long_log() {
        let mut payload = String::from("HEAD_START_MARKER\n");
        let chunk = "test some::passing_case_padding_line_for_huge_build_output ... ok\n";
        while payload.len() < 5 * 1024 * 1024 {
            payload.push_str(chunk);
        }
        payload.push_str("thread 'main' panicked at src/refund.rs:42: TAIL_PANIC_MARKER\n");
        assert!(payload.len() > 5 * 1024 * 1024);

        let mut cursor = std::io::Cursor::new(payload.as_bytes());
        let (captured, hit_cap) = read_stdin_head_tail(&mut cursor).expect("read");
        assert!(!hit_cap);
        assert!(captured.contains("HEAD_START_MARKER"));
        assert!(captured.contains("TAIL_PANIC_MARKER"));
        assert!(captured.len() <= MAX_STDIN_QUERY_BYTES + 2);
    }

    #[test]
    fn rejects_conflicting_modes_and_zero_list_count_and_handles_invalid_utf8_stdin() {
        assert!(
            parse(
                ["--agent", "-n", "2", "refund"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err(),
            "--agent -n 2 must be rejected"
        );
        assert!(
            parse(
                ["--agent", "--list", "refund"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err(),
            "--agent --list must be rejected"
        );
        assert!(
            parse(["--list=0", "refund"].into_iter().map(str::to_owned)).is_err(),
            "--list=0 must be rejected"
        );
        assert!(
            parse(["-n", "0", "refund"].into_iter().map(str::to_owned)).is_err(),
            "-n 0 must be rejected"
        );

        let raw = b"cargo test output \xff\xfe bad bytes round_refund_cents panicked";
        let mut cursor = std::io::Cursor::new(raw.as_slice());
        let (decoded, hit_cap) = read_stdin_head_tail(&mut cursor).expect("lossy decode");
        assert!(!hit_cap);
        assert!(decoded.contains("round_refund_cents"), "{decoded}");
    }

    #[test]
    fn serve_subcommand_parses_stdio_root_and_config_and_stops_at_double_dash() {
        let bare = parse_serve(&["--stdio".to_owned()])
            .expect("ok")
            .expect("some");
        assert_eq!(
            bare,
            ServeArgs {
                root: None,
                config_path: None
            }
        );

        let with_both = parse_serve(&[
            "--stdio".to_owned(),
            "--root".to_owned(),
            "/tmp/repo".to_owned(),
            "--config".to_owned(),
            "/tmp/c.toml".to_owned(),
        ])
        .expect("ok")
        .expect("some");
        assert_eq!(
            with_both,
            ServeArgs {
                root: Some(PathBuf::from("/tmp/repo")),
                config_path: Some(PathBuf::from("/tmp/c.toml")),
            }
        );

        let with_eq = parse_serve(&[
            "--stdio".to_owned(),
            "--root=/tmp/r2".to_owned(),
            "--config=/tmp/c2.toml".to_owned(),
        ])
        .expect("ok")
        .expect("some");
        assert_eq!(
            with_eq,
            ServeArgs {
                root: Some(PathBuf::from("/tmp/r2")),
                config_path: Some(PathBuf::from("/tmp/c2.toml")),
            }
        );

        assert!(parse_serve(&["--config".to_owned(), "/tmp/c.toml".to_owned()]).is_err());
        assert!(parse_serve(&["--stdio".to_owned(), "--unknown".to_owned()]).is_err());

        // Normal queries starting with "serve" (including `serve -- --stdio`) must not be hijacked.
        for normal in [
            &["serve", "static", "assets"][..],
            &["serve", "static", "assets", "--list"][..],
            &["serve", "static", "assets", "--agent"][..],
            &["serve", "--json", "static", "assets"][..],
            &["serve", "-n", "3", "static"][..],
            &["serve", "--", "x"][..],
            &["serve", "--", "--stdio"][..],
            &["serve", "--config", "--stdio"][..],
        ] {
            let owned: Vec<String> = normal.iter().map(|s| (*s).to_owned()).collect();
            assert!(!is_serve_invocation(&owned), "hijacked query: {normal:?}");
        }
        let parsed_double_dash = parse(["serve", "--", "--stdio"].into_iter().map(str::to_owned))
            .expect("ok")
            .expect("some");
        assert_eq!(parsed_double_dash.question, "serve --stdio");

        for serve_cmd in [
            &["serve", "--stdio"][..],
            &["serve", "--stdio", "--config", "/tmp/c.toml"][..],
            &["serve", "--config", "/tmp/c.toml", "--stdio"][..],
            &["serve", "--root", "/tmp/repo", "--stdio"][..],
            &["serve", "--stdio", "-C", "/tmp/repo"][..],
            &["serve", "--help"][..],
        ] {
            let owned: Vec<String> = serve_cmd.iter().map(|s| (*s).to_owned()).collect();
            assert!(is_serve_invocation(&owned), "missed serve: {serve_cmd:?}");
        }
    }
}
