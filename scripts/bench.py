#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic synthetic-repository generator and CLI benchmark harness for wherein.

Works on macOS, Linux, and Windows (Python 3.9+, standard library only).

Generates the two synthetic benchmarks cited in README.md and docs/COMPARISON.md:
  - <temp>/wherein-bench-5k       (5,000 Rust files, ~9.8 KB each, 46.9 MiB / 49.2 MB total)
  - <temp>/wherein-bench-2k-dense (2,000 Rust + TypeScript files, ~20.7 KB each, 39.6 MiB / 41.5 MB total)

Usage:
  python3 scripts/bench.py                  # generate repos (if missing) and benchmark release binary
  python3 scripts/bench.py --self-repo .    # also benchmark Q1 on the current wherein repository
  python3 scripts/bench.py --generate-only  # only generate the synthetic repositories

Native Linux performance baseline (default configuration, warm OS page cache):
  cargo build --release --locked
  python3 scripts/bench.py --runs 15 --with-stdio

Report both best and median with host and toolchain details. See AGENTS.md for
general Linux testing with Podman from macOS or Windows.
"""

import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time


def default_binary() -> str:
    if sys.platform == "win32":
        return os.path.join(".", "target", "release", "wherein.exe")
    return os.path.join(".", "target", "release", "wherein")


def git(cwd: str, *args: str) -> None:
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=bench",
            "-c",
            "user.email=bench@example.com",
            "-c",
            "init.defaultBranch=main",
            # Keep the generated files byte-identical across platforms (no CRLF conversion).
            "-c",
            "core.autocrlf=false",
            *args,
        ],
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def make_5k(root: str) -> None:
    if os.path.exists(os.path.join(root, ".git")):
        return
    os.makedirs(root, exist_ok=True)
    git(root, "init", "-q")
    for i in range(5000):
        folder = os.path.join(root, f"pkg_{i // 50:03d}")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"mod_{i:04d}.rs")
        lines = [f"// Module {i}\nuse std::collections::HashMap;\n\n"]
        for j in range(18):
            lines.append(
                f"pub fn compute_item_{i}_{j}(input_value: u64, factor: u64) -> u64 {{\n"
                f"    let mut acc = input_value.wrapping_mul(factor + {j});\n"
                f"    for step in 0..16 {{\n"
                f"        acc = acc.wrapping_add(step * {i + j + 1});\n"
                f"    }}\n"
                f"    let helper = helper_value_{i % 200}(acc);\n"
                f"    helper ^ acc\n"
                f"}}\n\n"
            )
        lines.append(f"pub fn helper_value_{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n")
        if i == 3742:
            lines.append(
                "\n/// Rounds refund amounts to the nearest cent with retry backoff.\n"
                "pub fn round_refund_cents(amount_mills: u64, retry_backoff_ms: u64) -> u64 {\n"
                "    (amount_mills + 5) / 10 + retry_backoff_ms * 0\n"
                "}\n"
            )
        content = "".join(lines)
        while len(content) < 9800:
            content += f"// filler comment line for module {i} describing state transitions and buffers\n"
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")


def make_2k_dense(root: str) -> None:
    if os.path.exists(os.path.join(root, ".git")):
        return
    os.makedirs(root, exist_ok=True)
    git(root, "init", "-q")
    for i in range(2000):
        folder = os.path.join(root, f"crates/svc_{i // 40:02d}/src")
        os.makedirs(folder, exist_ok=True)
        ext = "rs" if i % 2 == 0 else "ts"
        path = os.path.join(folder, f"handler_{i:04d}.{ext}")
        lines = []
        if ext == "rs":
            for j in range(60):
                lines.append(
                    f"pub struct HandlerState_{i}_{j} {{ pub counter: u64, pub limit: usize }}\n"
                    f"pub async fn process_request_{i}_{j}(state: &mut HandlerState_{i}_{j}, payload: &[u8]) -> usize {{\n"
                    f"    let checksum = payload.iter().fold(state.counter, |a, &b| a.wrapping_add(b as u64));\n"
                    f"    let next_id = shared_router_{i % 150}(checksum);\n"
                    f"    state.counter = next_id;\n"
                    f"    payload.len().min(state.limit)\n"
                    f"}}\n"
                )
            lines.append(f"pub fn shared_router_{i}(v: u64) -> u64 {{ v ^ 0x55aa }}\n")
            if i == 1512:
                lines.append(
                    "pub fn round_refund_cents(cents: u64) -> u64 { cents }\n"
                    "pub fn retry_backoff_delay(attempt: u32) -> u64 { 100 << attempt }\n"
                )
        else:
            for j in range(60):
                lines.append(
                    f"export interface Config_{i}_{j} {{ readonly retries: number; readonly timeoutMs: number; }}\n"
                    f"export async function dispatchEvent_{i}_{j}(cfg: Config_{i}_{j}, items: string[]): Promise<number> {{\n"
                    f"  const total = items.reduce((acc, item) => acc + item.length + cfg.retries, 0);\n"
                    f"  return sharedHelper_{i % 150}(total) + cfg.timeoutMs;\n"
                    f"}}\n"
                )
            lines.append(f"export function sharedHelper_{i}(n: number): number {{ return n + {i}; }}\n")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("".join(lines))
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")


def make_50k(root: str) -> None:
    """Generates a deterministic 50,000-file monorepo (~245 MiB) for large-scale benchmarks."""
    if os.path.exists(os.path.join(root, ".git")):
        return
    os.makedirs(root, exist_ok=True)
    git(root, "init", "-q")
    for i in range(50_000):
        folder = os.path.join(root, f"services/pkg_{i // 100:03d}/src")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, f"mod_{i:05d}.rs")
        lines = [f"// Module {i}\nuse std::collections::HashMap;\n\n"]
        for j in range(8):
            lines.append(
                f"pub fn compute_item_{i}_{j}(input_value: u64, factor: u64) -> u64 {{\n"
                f"    let mut acc = input_value.wrapping_mul(factor + {j});\n"
                f"    for step in 0..8 {{\n"
                f"        acc = acc.wrapping_add(step * {i + j + 1});\n"
                f"    }}\n"
                f"    let helper = helper_value_{i % 500}(acc);\n"
                f"    helper ^ acc\n"
                f"}}\n\n"
            )
        lines.append(f"pub fn helper_value_{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n")
        if i == 37_421:
            lines.append(
                "\n/// Rounds refund amounts to the nearest cent with retry backoff.\n"
                "pub fn round_refund_cents(amount_mills: u64, retry_backoff_ms: u64) -> u64 {\n"
                "    (amount_mills + 5) / 10 + retry_backoff_ms * 0\n"
                "}\n"
            )
        content = "".join(lines)
        while len(content) < 5000:
            content += f"// filler comment line for module {i} describing state transitions and buffers\n"
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")


def repo_bytes(root: str) -> tuple[int, int]:
    total = 0
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            total += os.path.getsize(os.path.join(dirpath, name))
            count += 1
    return count, total


def measure_cmd(cmd: list[str], runs: int) -> tuple[float, float]:
    for _ in range(2):
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    return times[0], times[len(times) // 2]


def measure_peak_rss_mib(cmd: list[str]) -> str:
    if sys.platform == "darwin" and os.path.exists("/usr/bin/time"):
        proc = subprocess.run(
            ["/usr/bin/time", "-l", *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=True,
        )
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr.decode("utf-8", "replace"))
        if m:
            return f"{int(m.group(1)) / (1024 * 1024):.1f} MiB"
    elif sys.platform == "win32":
        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        from ctypes import wintypes

        get_info = ctypes.windll.kernel32.K32GetProcessMemoryInfo
        get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD]
        get_info.restype = wintypes.BOOL
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait()
        # `Popen` keeps the process handle open after exit, so its peak working set is readable.
        if proc.returncode == 0:
            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(ProcessMemoryCounters)
            if get_info(int(proc._handle), ctypes.byref(counters), counters.cb):
                return f"{counters.PeakWorkingSetSize / (1024 * 1024):.1f} MiB"
    elif os.path.exists("/usr/bin/time"):
        proc = subprocess.run(
            ["/usr/bin/time", "-v", *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=True,
        )
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr.decode("utf-8", "replace"))
        if m:
            return f"{int(m.group(1)) / 1024.0:.1f} MiB"
    return "n/a"


def measure_stdio(binary: str, root: str, question: str, mode: str, runs: int, expected_stdout: bytes) -> tuple[float, float, float]:
    """Times foreground `wherein serve --stdio` (first query build + warm best/median) and verifies
    byte-for-byte parity against `expected_stdout`."""
    proc = subprocess.Popen(
        [binary, "serve", "--stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    req = json.dumps({"root": root, "question": question, "mode": mode}) + "\n"
    t0 = time.perf_counter()
    proc.stdin.write(req)
    proc.stdin.flush()
    first = json.loads(proc.stdout.readline())
    build_ms = (time.perf_counter() - t0) * 1000.0
    assert first.get("ok") and first.get("stdout", "").encode("utf-8") == expected_stdout, f"stdio parity mismatch on {root}"
    times = []
    for _ in range(runs):
        t1 = time.perf_counter()
        proc.stdin.write(req)
        proc.stdin.flush()
        resp = json.loads(proc.stdout.readline())
        dt = (time.perf_counter() - t1) * 1000.0
        assert resp.get("ok") and resp.get("stdout", "").encode("utf-8") == expected_stdout
        times.append(dt)
    proc.stdin.close()
    proc.wait(timeout=10)
    times.sort()
    return build_ms, times[0], times[len(times) // 2]


def bench_repo(binary: str, label: str, root: str, runs: int, show_git_others: bool, with_stdio: bool) -> None:
    question = "where are refunds rounded and how does the retry backoff work"
    count, total_bytes = repo_bytes(root)
    mib = total_bytes / (1024 * 1024)
    mb = total_bytes / 1_000_000
    avg_kb = (total_bytes / max(count, 1)) / 1000.0
    ask_best, ask_med = measure_cmd([binary, "-C", root, question], runs)
    agent_best, agent_med = measure_cmd([binary, "-C", root, "--agent", question], runs)
    ask_out = subprocess.run([binary, "-C", root, question], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    agent_out = subprocess.run(
        [binary, "-C", root, "--agent", question],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    ).stdout
    ask_bytes = len(ask_out)
    agent_bytes = len(agent_out)
    rg_str = "n/a"
    if shutil.which("rg"):
        rg_times = []
        for _ in range(runs):
            t0 = time.perf_counter()
            subprocess.run(
                ["rg", "-i", "-c", "refund|retry|backoff|round", root],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            rg_times.append((time.perf_counter() - t0) * 1000.0)
        rg_times.sort()
        rg_str = f"{rg_times[0]:.1f} ms (med {rg_times[len(rg_times)//2]:.1f})"
    rss_str = measure_peak_rss_mib([binary, "-C", root, question])
    stdio_str = ""
    if with_stdio:
        s_build, s_best, s_med = measure_stdio(binary, root, question, "agent", runs, agent_out)
        stdio_str = f"  stdio-agent: {s_best:.2f} ms (med {s_med:.2f}, build {s_build:.1f} ms)"
    git_str = ""
    if show_git_others and shutil.which("git"):
        g_best, g_med = measure_cmd(
            [
                "git",
                "-C",
                root,
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            runs,
        )
        git_str = f"  git-others: {g_best:5.1f} ms (med {g_med:5.1f})"
    print(
        f"{label:28s}  {mib:5.1f} MiB ({mb:4.1f} MB, {avg_kb:4.1f} KB/f)  "
        f"ASK: {ask_best:5.2f} ms (med {ask_med:5.2f}, {ask_bytes} B)  "
        f"agent: {agent_best:5.2f} ms (med {agent_med:5.2f}, {agent_bytes} B)  "
        f"RSS: {rss_str:>8s}  rg -c: {rg_str}{stdio_str}{git_str}"
    )


def bench_other_repo(binary: str, root: str, question: str, runs: int) -> None:
    """Times one real repository: the very first run (closest to a cold start, including any
    antivirus scanning of files not yet seen), then best and median of warm runs per mode."""
    first_t0 = time.perf_counter()
    subprocess.run([binary, "-C", root, question], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    first = (time.perf_counter() - first_t0) * 1000.0
    listing = subprocess.run(
        [binary, "-C", root, "--agent", "--json", question],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    parsed = json.loads(listing.stdout)
    omitted = parsed.get("omitted_files", 0)
    print(f"repo {root}")
    print(f"  files indexed: {len(parsed['files'])}  omitted past cap: {omitted}  first run: {first:.1f} ms")
    for mode, extra in [("ASK", []), ("--agent", ["--agent"]), ("--list 5", ["--list", "5"])]:
        cmd = [binary, "-C", root, *extra, question]
        best, median = measure_cmd(cmd, runs)
        print(f"  {mode:9s} best: {best:7.2f} ms  median: {median:7.2f} ms")
    print(f"  peak RSS (ASK): {measure_peak_rss_mib([binary, '-C', root, question])}")
    if shutil.which("git"):
        g_best, g_med = measure_cmd(
            ["git", "-C", root, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
             "ls-files", "--others", "--exclude-standard", "-z"],
            runs,
        )
        print(f"  git ls-files --others: best {g_best:.1f} ms (med {g_med:.1f})")
    seeds = [seed["path"] for seed in parsed.get("seeds", [])]
    print(f"  --agent seeds: {seeds}")


def bench_self_repo(binary: str, root: str, runs: int) -> None:
    question = "how does secret redaction handle ANSI escape codes and private keys?"
    for mode, extra in [("ASK", []), ("--agent", ["--agent"]), ("--list 5", ["--list", "5"])]:
        cmd = [binary, "-C", root, *extra, question]
        best, median = measure_cmd(cmd, runs)
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
        extra_info = ""
        if mode in ("ASK", "--agent"):
            jout = subprocess.run(
                [binary, "-C", root, *extra, "--json", question],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
            ).stdout
            parsed = json.loads(jout)
            if mode == "ASK":
                attached = [a["path"] for a in parsed["attached"]]
                extra_info = f"  files={len(parsed['files'])} attached={attached}"
            else:
                seeds = [s["path"] for s in parsed["seeds"]]
                extra_info = f"  files={len(parsed['files'])} seeds={seeds}"
        print(
            f"self-repo {mode:18s}  best: {best:6.2f} ms  median: {median:6.2f} ms  "
            f"bytes: {len(out):6d} (~{len(out)//4} tok){extra_info}"
        )


def main() -> None:
    tmp = tempfile.gettempdir()
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate-only", action="store_true")
    parser.add_argument("--bin", default=default_binary())
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--dir-5k", default=os.path.join(tmp, "wherein-bench-5k"))
    parser.add_argument("--dir-2k", default=os.path.join(tmp, "wherein-bench-2k-dense"))
    parser.add_argument("--dir-50k", default=os.path.join(tmp, "wherein-bench-50k"))
    parser.add_argument("--with-50k", action="store_true", help="Also generate and benchmark the 50,000-file synthetic tier")
    parser.add_argument("--with-stdio", action="store_true", help="Also benchmark foreground `wherein serve --stdio` warm queries")
    parser.add_argument("--self-repo", default=None)
    parser.add_argument("--git-others", action="store_true", help="Also time standalone git ls-files --others")
    parser.add_argument("--repo", action="append", default=[], help="Also benchmark this real Git repository (repeatable)")
    parser.add_argument(
        "--question",
        default="where are errors handled and how does configuration loading work",
        help="Question used for --repo benchmarks",
    )
    parser.add_argument("--skip-synthetic", action="store_true", help="Only run --repo / --self-repo benchmarks")
    args = parser.parse_args()

    if args.skip_synthetic:
        for repo in args.repo:
            bench_other_repo(args.bin, repo, args.question, args.runs)
        if args.self_repo:
            bench_self_repo(args.bin, args.self_repo, args.runs)
        return

    make_5k(args.dir_5k)
    make_2k_dense(args.dir_2k)
    if args.with_50k:
        make_50k(args.dir_50k)
    if args.generate_only:
        print("Synthetic benchmarks ready.")
        return

    bench_repo(args.bin, "synth-5k (5000 files)", args.dir_5k, args.runs, args.git_others, args.with_stdio)
    bench_repo(args.bin, "synth-2k-dense (2000 files)", args.dir_2k, args.runs, args.git_others, args.with_stdio)
    if args.with_50k:
        bench_repo(args.bin, "synth-50k (50000 files)", args.dir_50k, args.runs, args.git_others, args.with_stdio)
    if args.self_repo:
        bench_self_repo(args.bin, args.self_repo, args.runs)
    for repo in args.repo:
        bench_other_repo(args.bin, repo, args.question, args.runs)


if __name__ == "__main__":
    main()
