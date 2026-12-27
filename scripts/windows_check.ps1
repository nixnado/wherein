# SPDX-License-Identifier: Apache-2.0
<#
.SYNOPSIS
    Runs full verification, Windows-specific security/confinement checks, and reproducible
    performance benchmarks for `wherein` on Windows, writing a shareable diagnostic report.

.DESCRIPTION
    Copy the `wherein` repository to a Windows machine (including its `.git` folder, for example
    with `git clone` or by copying the whole checkout; the self-repo benchmark needs a Git
    repository) and run from any folder:
        powershell -ExecutionPolicy Bypass -File scripts\windows_check.ps1

    Requirements on PATH: Rust (cargo, rustc) and Git. Python 3 and ripgrep (rg) are optional
    (without Python 3, the script uses its built-in PowerShell generator and benchmark runner).

    Optional parameters:
        -Runs 15                Number of benchmark iterations (default: 15)
        -ExtraRepo C:\path      Optional real Git repository on your Windows machine to benchmark
        -ReportPath <file>      Output report file (default: windows-diagnostics-report.txt)
        -Trace                  Capture a Windows Performance Recorder (WPR) ETW trace
                                (CPU + FileIO, the Windows equivalent of perf + strace) around
                                the synth-5k run. Requires an Administrator PowerShell prompt.

    Share the generated `windows-diagnostics-report.txt` back to update docs and tune Windows
    performance/confinement.
#>

param(
    [int]$Runs = 15,
    [string]$ExtraRepo = "",
    [string]$ReportPath = "windows-diagnostics-report.txt",
    [switch]$Trace
)

# "Continue", not "Stop": Windows PowerShell 5.1 turns every stderr line of a native command
# (cargo prints its progress there) into an error record when stderr is redirected, so "Stop"
# would abort the script at the first `cargo` call. Failures are detected through exit codes.
$ErrorActionPreference = "Continue"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$Report = [System.Collections.Generic.List[string]]::new()

function Write-Section([string]$Title) {
    $line = "=" * 72
    Write-Host ""
    Write-Host $line -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host $line -ForegroundColor Cyan
    $Report.Add("")
    $Report.Add($line)
    $Report.Add("  $Title")
    $Report.Add($line)
}

function Log-Line([string]$Text) {
    Write-Host $Text
    $Report.Add($Text)
}

function Run-Logged([string]$Label, [scriptblock]$Action) {
    Log-Line ""
    Log-Line ">>> $Label"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $global:LASTEXITCODE = 0
    try {
        # "$_" renders stderr error records as their plain message text.
        $output = & $Action 2>&1 | ForEach-Object { "$_" } | Out-String
        $exit = $LASTEXITCODE
    } catch {
        $output = "EXCEPTION: $_"
        $exit = 1
    }
    $sw.Stop()
    if ($output.Trim().Length -gt 0) {
        Log-Line ($output.TrimEnd())
    }
    Log-Line ("<<< exit={0} elapsed={1:N2}s" -f $exit, $sw.Elapsed.TotalSeconds)
    return $exit
}

# Returns @{ Exe = <command>; Args = <prefix arguments> } for a working Python 3, or $null.
# A hashtable rather than an array: PowerShell unrolls a one-element array on return, which
# would turn @("python") into the string "python" and make $py[0] the character 'p'.
function Find-Python {
    foreach ($candidate in @(
        @{ Exe = "py"; Args = @("-3") },
        @{ Exe = "python"; Args = @() },
        @{ Exe = "python3"; Args = @() }
    )) {
        if (-not (Get-Command $candidate.Exe -ErrorAction SilentlyContinue)) { continue }
        try {
            # The Microsoft Store `python` alias exits non-zero or prints nothing useful.
            $ver = (& $candidate.Exe @($candidate.Args + @("--version")) 2>&1 | ForEach-Object { "$_" }) -join " "
            if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3") {
                $candidate.Version = $ver.Trim()
                return $candidate
            }
        } catch {}
    }
    return $null
}

function Import-MsvcEnv {
    if (Get-Command link.exe -ErrorAction SilentlyContinue) {
        return "already on PATH"
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $installPaths = @()
    if (Test-Path $vswhere) {
        try {
            $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
            if ($found) { $installPaths += $found.Trim() }
        } catch {}
    }
    foreach ($base in @(
        "C:\Program Files\Microsoft Visual Studio\2022",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022",
        "C:\Program Files\Microsoft Visual Studio\2019",
        "C:\Program Files (x86)\Microsoft Visual Studio\2019"
    )) {
        if (Test-Path $base) {
            Get-ChildItem $base -Directory -ErrorAction SilentlyContinue | ForEach-Object { $installPaths += $_.FullName }
        }
    }
    foreach ($dir in ($installPaths | Select-Object -Unique)) {
        $vcvars = Join-Path $dir "VC\Auxiliary\Build\vcvars64.bat"
        if (-not (Test-Path $vcvars)) { continue }
        $dump = cmd /c "`"$vcvars`" >nul 2>&1 && set" 2>$null
        if ($LASTEXITCODE -eq 0 -and $dump) {
            foreach ($line in $dump) {
                $eq = $line.IndexOf('=')
                if ($eq -gt 0) {
                    $name = $line.Substring(0, $eq)
                    $val = $line.Substring($eq + 1)
                    [System.Environment]::SetEnvironmentVariable($name, $val, "Process")
                }
            }
            if (Get-Command link.exe -ErrorAction SilentlyContinue) {
                return "loaded from $vcvars"
            }
        }
    }
    return "not found on PATH"
}

function Invoke-GitBench([string]$Cwd, [string[]]$GitArgs) {
    & git -C $Cwd -c user.name=bench -c user.email=bench@example.com -c init.defaultBranch=main -c core.autocrlf=false @GitArgs *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "git $($GitArgs -join ' ') failed in $Cwd (exit $LASTEXITCODE)"
    }
}

# Byte-identical PowerShell fallback for scripts/bench.py make_5k / make_2k_dense when Python 3 is absent.
function Ensure-SyntheticReposPs([string]$Dir5k, [string]$Dir2k) {
    $enc = [System.Text.UTF8Encoding]::new($false)
    if (-not (Test-Path (Join-Path $Dir5k ".git"))) {
        New-Item -ItemType Directory -Force $Dir5k | Out-Null
        Invoke-GitBench $Dir5k @("init", "-q")
        for ($i = 0; $i -lt 5000; $i++) {
            $folder = Join-Path $Dir5k ("pkg_{0:D3}" -f [int][math]::Floor($i / 50))
            [System.IO.Directory]::CreateDirectory($folder) | Out-Null
            $sb = [System.Text.StringBuilder]::new(10240)
            [void]$sb.Append("// Module $i`nuse std::collections::HashMap;`n`n")
            for ($j = 0; $j -lt 18; $j++) {
                [void]$sb.Append("pub fn compute_item_${i}_${j}(input_value: u64, factor: u64) -> u64 {`n")
                [void]$sb.Append("    let mut acc = input_value.wrapping_mul(factor + $j);`n")
                [void]$sb.Append("    for step in 0..16 {`n")
                [void]$sb.Append("        acc = acc.wrapping_add(step * $($i + $j + 1));`n")
                [void]$sb.Append("    }`n")
                [void]$sb.Append("    let helper = helper_value_$($i % 200)(acc);`n")
                [void]$sb.Append("    helper ^ acc`n")
                [void]$sb.Append("}`n`n")
            }
            [void]$sb.Append("pub fn helper_value_${i}(x: u64) -> u64 { x.wrapping_add($i) }`n")
            if ($i -eq 3742) {
                [void]$sb.Append("`n/// Rounds refund amounts to the nearest cent with retry backoff.`n")
                [void]$sb.Append("pub fn round_refund_cents(amount_mills: u64, retry_backoff_ms: u64) -> u64 {`n")
                [void]$sb.Append("    (amount_mills + 5) / 10 + retry_backoff_ms * 0`n")
                [void]$sb.Append("}`n")
            }
            while ($sb.Length -lt 9800) {
                [void]$sb.Append("// filler comment line for module $i describing state transitions and buffers`n")
            }
            [System.IO.File]::WriteAllText((Join-Path $folder ("mod_{0:D4}.rs" -f $i)), $sb.ToString(), $enc)
        }
        Invoke-GitBench $Dir5k @("add", "-A")
        Invoke-GitBench $Dir5k @("commit", "-qm", "init")
    }
    if (-not (Test-Path (Join-Path $Dir2k ".git"))) {
        New-Item -ItemType Directory -Force $Dir2k | Out-Null
        Invoke-GitBench $Dir2k @("init", "-q")
        for ($i = 0; $i -lt 2000; $i++) {
            $folder = Join-Path $Dir2k ("crates\svc_{0:D2}\src" -f [int][math]::Floor($i / 40))
            [System.IO.Directory]::CreateDirectory($folder) | Out-Null
            $ext = if ($i % 2 -eq 0) { "rs" } else { "ts" }
            $sb = [System.Text.StringBuilder]::new(24576)
            if ($ext -eq "rs") {
                for ($j = 0; $j -lt 60; $j++) {
                    [void]$sb.Append("pub struct HandlerState_${i}_${j} { pub counter: u64, pub limit: usize }`n")
                    [void]$sb.Append("pub async fn process_request_${i}_${j}(state: &mut HandlerState_${i}_${j}, payload: &[u8]) -> usize {`n")
                    [void]$sb.Append("    let checksum = payload.iter().fold(state.counter, |a, &b| a.wrapping_add(b as u64));`n")
                    [void]$sb.Append("    let next_id = shared_router_$($i % 150)(checksum);`n")
                    [void]$sb.Append("    state.counter = next_id;`n")
                    [void]$sb.Append("    payload.len().min(state.limit)`n")
                    [void]$sb.Append("}`n")
                }
                [void]$sb.Append("pub fn shared_router_${i}(v: u64) -> u64 { v ^ 0x55aa }`n")
                if ($i -eq 1512) {
                    [void]$sb.Append("pub fn round_refund_cents(cents: u64) -> u64 { cents }`n")
                    [void]$sb.Append("pub fn retry_backoff_delay(attempt: u32) -> u64 { 100 << attempt }`n")
                }
            } else {
                for ($j = 0; $j -lt 60; $j++) {
                    [void]$sb.Append("export interface Config_${i}_${j} { readonly retries: number; readonly timeoutMs: number; }`n")
                    [void]$sb.Append("export async function dispatchEvent_${i}_${j}(cfg: Config_${i}_${j}, items: string[]): Promise<number> {`n")
                    [void]$sb.Append("  const total = items.reduce((acc, item) => acc + item.length + cfg.retries, 0);`n")
                    [void]$sb.Append("  return sharedHelper_$($i % 150)(total) + cfg.timeoutMs;`n")
                    [void]$sb.Append("}`n")
                }
                [void]$sb.Append("export function sharedHelper_${i}(n: number): number { return n + $i; }`n")
            }
            [System.IO.File]::WriteAllText((Join-Path $folder ("handler_{0:D4}.$ext" -f $i)), $sb.ToString(), $enc)
        }
        Invoke-GitBench $Dir2k @("add", "-A")
        Invoke-GitBench $Dir2k @("commit", "-qm", "init")
    }
}

if (-not ("WhereinProcMem" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential)]
public struct WhereinPmc {
    public uint cb;
    public uint PageFaultCount;
    public UIntPtr PeakWorkingSetSize;
    public UIntPtr WorkingSetSize;
    public UIntPtr QuotaPeakPagedPoolUsage;
    public UIntPtr QuotaPagedPoolUsage;
    public UIntPtr QuotaPeakNonPagedPoolUsage;
    public UIntPtr QuotaNonPagedPoolUsage;
    public UIntPtr PagefileUsage;
    public UIntPtr PeakPagefileUsage;
}
public static class WhereinProcMem {
    [DllImport("kernel32.dll")]
    public static extern bool K32GetProcessMemoryInfo(IntPtr hProcess, out WhereinPmc ppsmemCounters, uint cb);
}
"@
}

function Measure-ExePs([string]$Exe, [string[]]$ExeArgs, [int]$Iterations) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    $psi.Arguments = ($ExeArgs | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $times = [System.Collections.Generic.List[double]]::new()
    $peak = [uint64]0
    $outBytes = 0
    for ($k = 0; $k -lt ($Iterations + 2); $k++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $p = [System.Diagnostics.Process]::Start($psi)
        $out = $p.StandardOutput.ReadToEnd()
        [void]$p.StandardError.ReadToEnd()
        $p.WaitForExit()
        $sw.Stop()
        if ($p.ExitCode -ne 0) {
            throw "$Exe $($psi.Arguments) exited with $($p.ExitCode)"
        }
        if ($k -ge 2) {
            $times.Add($sw.Elapsed.TotalMilliseconds)
            $pmc = New-Object WhereinPmc
            $pmc.cb = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($pmc)
            if ([WhereinProcMem]::K32GetProcessMemoryInfo($p.Handle, [ref]$pmc, $pmc.cb)) {
                $ws = $pmc.PeakWorkingSetSize.ToUInt64()
                if ($ws -gt $peak) { $peak = $ws }
            }
            $outBytes = [System.Text.Encoding]::UTF8.GetByteCount($out)
        }
        $p.Dispose()
    }
    $sorted = $times | Sort-Object
    return @{
        Best = $sorted[0]
        Median = $sorted[[int][math]::Floor($sorted.Count / 2)]
        PeakMiB = $peak / 1MB
        Bytes = $outBytes
    }
}

Write-Section "1. Windows Environment & Toolchain"
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $cs = Get-CimInstance Win32_ComputerSystem
    $drive = (Split-Path -Qualifier $RepoRoot).TrimEnd(":")
    $vol = Get-Volume -DriveLetter $drive -ErrorAction SilentlyContinue
    Log-Line "OS:            $($os.Caption) ($($os.Version), Build $($os.BuildNumber), $($os.OSArchitecture))"
    Log-Line "CPU:           $($cpu.Name) (Physical: $($cpu.NumberOfCores), Logical: $($cpu.NumberOfLogicalProcessors))"
    Log-Line ("RAM:           {0:N1} GiB" -f ($cs.TotalPhysicalMemory / 1GB))
    if ($vol) {
        Log-Line "Repo Volume:   $($drive):\ ($($vol.FileSystemType), FileSystemLabel='$($vol.FileSystemLabel)')"
    }
} catch {
    Log-Line "OS/CPU query warning: $_"
}

try {
    # Real-time antivirus scanning of every opened file usually dominates file-open cost on Windows.
    $mp = Get-MpPreference -ErrorAction SilentlyContinue
    if ($mp) {
        Log-Line "Defender RTP:  DisableRealtimeMonitoring=$($mp.DisableRealtimeMonitoring)"
        $tempPath = [System.IO.Path]::GetTempPath()
        $paths = @($mp.ExclusionPath | Where-Object { $_ })
        if ($paths | Where-Object { $_ -like "N/A*" }) {
            # Non-administrators get a placeholder string instead of the exclusion list.
            Log-Line "Defender excl: unknown (run as administrator to read exclusions)"
        } else {
            $excluded = @($paths | Where-Object {
                $RepoRoot.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) -or
                $tempPath.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase)
            })
            Log-Line "Defender excl: repo or temp folder excluded=$($excluded.Count -gt 0)"
        }
    }
} catch {
    Log-Line "Defender:      (unavailable / restricted)"
}
try {
    $av = Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
    if ($av) {
        $names = @($av | ForEach-Object { $_.displayName } | Where-Object { $_ }) -join ", "
        if ($names) { Log-Line "Antivirus:     $names" }
    }
} catch {}
try {
    $sac = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name VerifiedAndReputablePolicyState -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    $sacLabel = switch ($sac) {
        0 { "Off (0)" }
        1 { "On / Enforce (1) -- WARNING: blocks unsigned Cargo build scripts and compiled binaries (os error 4551)" }
        2 { "Evaluation (2)" }
        default { "unknown ($sac)" }
    }
    Log-Line "SmartAppCtrl:  $sacLabel"
} catch {}
try {
    $longPaths = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled
    Log-Line "LongPaths:     LongPathsEnabled=$longPaths"
} catch {}
Log-Line "Temp folder:   $([System.IO.Path]::GetTempPath())"

# Settings that change every timing below, so reports from different runs can be compared.
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    Log-Line "Administrator: $isAdmin"
} catch {}
try {
    $partition = Get-Partition -DriveLetter $drive -ErrorAction Stop
    $disk = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq "$($partition.DiskNumber)" }
    if ($disk) {
        Log-Line "Repo disk:     $($disk.MediaType), $($disk.BusType), $($disk.FriendlyName)"
    }
} catch {
    Log-Line "Repo disk:     (unavailable)"
}
try {
    $plan = (powercfg /getactivescheme 2>$null) -join " "
    if ($plan) { Log-Line "Power plan:    $($plan.Trim())" }
    $battery = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($battery) {
        # BatteryStatus 2 means the charger is connected.
        $onCharger = $battery.BatteryStatus -eq 2
        Log-Line "Power:         on charger=$onCharger, battery=$($battery.EstimatedChargeRemaining)%"
    } else {
        Log-Line "Power:         no battery (desktop)"
    }
} catch {}
if (Get-Command git -ErrorAction SilentlyContinue) {
    Log-Line ("git autocrlf:  {0}" -f ((git config --get core.autocrlf) -join ""))
    Log-Line ("git fscache:   {0}" -f ((git config --get core.fscache) -join ""))
    # Which code was tested: the commit, and how many files differ from it.
    if (Test-Path (Join-Path $RepoRoot ".git")) {
        $commit = (git -C $RepoRoot rev-parse --short HEAD 2>$null) -join ""
        $changed = @(git -C $RepoRoot status --porcelain 2>$null).Count
        Log-Line "Code tested:   commit $commit, $changed changed or new files"
    } else {
        Log-Line "Code tested:   unknown (no .git folder was copied)"
    }
}

foreach ($tool in @(
    @{ Name = "rustc"; Args = @("--version", "--verbose") },
    @{ Name = "cargo"; Args = @("--version") },
    @{ Name = "git"; Args = @("--version") },
    @{ Name = "rg"; Args = @("--version") }
)) {
    if (Get-Command $tool.Name -ErrorAction SilentlyContinue) {
        $v = (& $tool.Name @($tool.Args) 2>&1 | Select-Object -First 2) -join " | "
        Log-Line ("{0,-14} {1}" -f "$($tool.Name):", $v)
    } else {
        Log-Line ("{0,-14} not installed" -f "$($tool.Name):")
    }
}

$py = Find-Python
if ($py) {
    Log-Line ("{0,-14} {1} ({2})" -f "python:", $py.Version, ((@($py.Exe) + $py.Args) -join " "))
} else {
    Log-Line "python:        not installed (using built-in PowerShell synthetic repo generator and benchmark runner)"
}
$msvcStatus = Import-MsvcEnv
Log-Line ("{0,-14} {1}" -f "msvc link:", $msvcStatus)

Write-Section "2. Build, Lint, Rustdoc, and Full Test Suite"
$failed = 0
if ((Run-Logged "cargo fmt --all -- --check" { cargo fmt --all -- --check }) -ne 0) { $failed++ }
if ((Run-Logged "cargo clippy --all-targets --all-features -- -D warnings" { cargo clippy --all-targets --all-features -- -D warnings }) -ne 0) { $failed++ }
if ((Run-Logged "cargo clippy --no-default-features -- -D warnings" { cargo clippy --no-default-features -- -D warnings }) -ne 0) { $failed++ }
if ((Run-Logged "cargo test --all-features --locked" { cargo test --all-features --locked }) -ne 0) { $failed++ }
if ((Run-Logged "cargo test --no-default-features --locked" { cargo test --no-default-features --locked }) -ne 0) { $failed++ }

$env:RUSTDOCFLAGS = "-D warnings"
if ((Run-Logged "cargo doc --no-deps --all-features --locked" { cargo doc --no-deps --all-features --locked }) -ne 0) { $failed++ }
Remove-Item Env:RUSTDOCFLAGS -ErrorAction SilentlyContinue

if ((Run-Logged "cargo build --release --locked" { cargo build --release --locked }) -ne 0) { $failed++ }

$BinPath = Join-Path $RepoRoot "target\release\wherein.exe"
if (Test-Path $BinPath) {
    $bytes = (Get-Item $BinPath).Length
    Log-Line ("Release binary: {0} ({1:N0} bytes / {2:N2} MiB)" -f $BinPath, $bytes, ($bytes / 1MB))
} else {
    Log-Line "ERROR: target\release\wherein.exe not found!"
    $failed++
}

Write-Section "3. Windows Live CLI & Piped Stdin / CRLF Diagnostics"
if (Test-Path $BinPath) {
    # Verify piped stdin with non-UTF-8 bytes + CRLF + JSON output on Windows.
    $rawBytes = [System.Text.Encoding]::UTF8.GetBytes("test build output`r`n") + [byte[]](0xFF, 0xFE) + [System.Text.Encoding]::UTF8.GetBytes("`r`nsecret redaction ANSI escape codes private keys`r`n")
    $psi = [System.Diagnostics.ProcessStartInfo]::new($BinPath, '--list 5 --json')
    $psi.WorkingDirectory = $RepoRoot
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        $proc.StandardInput.BaseStream.Write($rawBytes, 0, $rawBytes.Length)
        $proc.StandardInput.Close()
        $proc.WaitForExit()
        $stdinOut = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        $stdinExit = $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
    Log-Line "Piped non-UTF8 CRLF stdin --list 5 --json: exit=$stdinExit"
    if ($stdinExit -eq 0) {
        Log-Line ($stdinOut.TrimEnd())
    } else {
        Log-Line "FAILED: $stdinOut"
        $failed++
    }
}

Write-Section "4. Synthetic Benchmarks (CLI + git-others + ripgrep + Peak RSS)"
# Never reuse an unrelated Git checkout or stale fixture from a previous run.
$tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$fixtureRoot = Join-Path $tempRoot ("wherein-bench-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $fixtureRoot -ErrorAction Stop | Out-Null
$Dir5k = Join-Path $fixtureRoot "5k"
$Dir2k = Join-Path $fixtureRoot "2k-dense"
if ($py -and (Test-Path $BinPath)) {
    $pyExe = $py.Exe
    $pyArgs = @($py.Args)
    $pyArgs += @(
        "scripts\bench.py",
        "--bin", $BinPath,
        "--runs", "$Runs",
        "--dir-5k", $Dir5k,
        "--dir-2k", $Dir2k,
        "--git-others"
    )
    if (Test-Path (Join-Path $RepoRoot ".git")) {
        $pyArgs += @("--self-repo", $RepoRoot)
    } else {
        Log-Line "Note: $RepoRoot has no .git folder, so the self-repo benchmark is skipped."
    }
    if ((Run-Logged "scripts/bench.py --runs $Runs --git-others (synthetic + self-repo)" { & $pyExe @pyArgs }) -ne 0) { $failed++ }
} elseif (Test-Path $BinPath) {
    Log-Line "Python 3 not found; running built-in PowerShell synthetic benchmark fallback."
    if ((Run-Logged "Generate synthetic repos (PowerShell fallback)" { Ensure-SyntheticReposPs $Dir5k $Dir2k }) -ne 0) {
        $failed++
    } else {
        $q = "where are refunds rounded and how does the retry backoff work"
        foreach ($entry in @(
            @{ Label = "synth-5k (5000 files)"; Path = $Dir5k },
            @{ Label = "synth-2k-dense (2000 files)"; Path = $Dir2k }
        )) {
            $ask = Measure-ExePs $BinPath @("-C", $entry.Path, $q) $Runs
            $agent = Measure-ExePs $BinPath @("-C", $entry.Path, "--agent", $q) $Runs
            $gitOth = Measure-ExePs "git" @("-C", $entry.Path, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "ls-files", "--others", "--exclude-standard", "-z") $Runs
            Log-Line ("{0,-28}  ASK: {1,6:N2} ms (med {2,6:N2}, {3} B)  agent: {4,6:N2} ms (med {5,6:N2}, {6} B)  RSS: {7,5:N1} MiB  git-others: {8,5:N1} ms (med {9,5:N1})" -f `
                $entry.Label, $ask.Best, $ask.Median, $ask.Bytes, $agent.Best, $agent.Median, $agent.Bytes, $ask.PeakMiB, $gitOth.Best, $gitOth.Median)
        }
        if (Test-Path (Join-Path $RepoRoot ".git")) {
            $selfQ = "how does secret redaction handle ANSI escape codes and private keys?"
            foreach ($mode in @(
                @{ Label = "ASK"; Extra = @() },
                @{ Label = "--agent"; Extra = @("--agent") },
                @{ Label = "--list 5"; Extra = @("--list", "5") }
            )) {
                $m = Measure-ExePs $BinPath (@("-C", $RepoRoot) + $mode.Extra + @($selfQ)) $Runs
                Log-Line ("self-repo {0,-18}  best: {1,6:N2} ms  median: {2,6:N2} ms  bytes: {3,6}" -f $mode.Label, $m.Best, $m.Median, $m.Bytes)
            }
        }
    }
} else {
    Log-Line "Skipping synthetic benchmarks (release binary missing)."
}

Write-Section "5. Multi-turn Workspace Warm Benchmarks (Q1 + distinct Q2 + identical check)"
if ((Test-Path $Dir5k) -and (Test-Path $Dir2k)) {
    if ((Run-Logged "cargo run --release --locked --example bench_workspace" {
        cargo run --release --locked --example bench_workspace -- $Dir5k $Dir2k
    }) -ne 0) { $failed++ }
} else {
    Log-Line "Skipping bench_workspace (synthetic repos were not generated)."
}

if ($ExtraRepo -and (Test-Path $ExtraRepo) -and (Test-Path $BinPath)) {
    Write-Section "6. Optional Real-Repo Windows Benchmark ($ExtraRepo)"
    if ($py) {
        # First run, best/median per mode, peak working set, git untracked-scan cost and seeds.
        $repoArgs = @($py.Args) + @(
            "scripts\bench.py", "--bin", $BinPath, "--runs", "$Runs",
            "--skip-synthetic", "--repo", $ExtraRepo
        )
        if ((Run-Logged "scripts/bench.py --skip-synthetic --repo $ExtraRepo" { & $py.Exe @repoArgs }) -ne 0) { $failed++ }
    } else {
        $q = "where are errors handled and how does configuration loading work"
        foreach ($mode in @(@(), @("--agent"))) {
            $times = @()
            for ($i = 0; $i -lt 2; $i++) { & $BinPath -C $ExtraRepo @mode $q > $null 2> $null }
            for ($i = 0; $i -lt $Runs; $i++) {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                & $BinPath -C $ExtraRepo @mode $q > $null 2> $null
                $sw.Stop()
                $times += $sw.Elapsed.TotalMilliseconds
            }
            $sorted = $times | Sort-Object
            $label = if ($mode.Count -gt 0) { "--agent" } else { "ASK" }
            Log-Line ("{0,-8} best={1:N2} ms (med {2:N2})" -f $label, $sorted[0], $sorted[[math]::Floor($Runs / 2)])
        }
    }
}

if ($Trace) {
    Write-Section "7. Optional ETW Performance Trace (WPR CPU + FileIO)"
    $tracePath = Join-Path $RepoRoot "wherein-trace.etl"
    if (-not $isAdmin) {
        Log-Line "Skipping -Trace: WPR ETW capture requires an Administrator PowerShell prompt."
    } elseif (-not (Get-Command wpr.exe -ErrorAction SilentlyContinue)) {
        Log-Line "Skipping -Trace: wpr.exe not found."
    } elseif (-not (Test-Path $BinPath) -or -not (Test-Path $Dir5k)) {
        Log-Line "Skipping -Trace: release binary or synth-5k repo missing."
    } else {
        $q = "where are refunds rounded and how does the retry backoff work"
        # Warm OS cache before tracing so the ETL captures steady-state hotspots.
        & $BinPath -C $Dir5k $q > $null 2> $null
        & wpr.exe -cancel > $null 2> $null
        $startExit = Run-Logged "wpr -start CPU -start FileIO -filemode" { wpr.exe -start CPU -start FileIO -filemode }
        if ($startExit -eq 0) {
            for ($i = 0; $i -lt 5; $i++) {
                & $BinPath -C $Dir5k $q > $null 2> $null
            }
            $stopExit = Run-Logged "wpr -stop $tracePath" { wpr.exe -stop $tracePath }
            if ($stopExit -eq 0 -and (Test-Path $tracePath)) {
                $etlMiB = (Get-Item $tracePath).Length / 1MB
                Log-Line ("Saved ETW trace: {0} ({1:N1} MiB). Open in Windows Performance Analyzer (WPA) to inspect CPU samples and FileIO CreateFile counts." -f $tracePath, $etlMiB)
            }
        } else {
            & wpr.exe -cancel > $null 2> $null
        }
    }
}

Write-Section "Summary"
Log-Line "Failed steps: $failed"
$resolvedFixture = (Resolve-Path -LiteralPath $fixtureRoot -ErrorAction Stop).ProviderPath
if ($resolvedFixture -eq $fixtureRoot -and
    (Split-Path -Leaf $resolvedFixture) -match '^wherein-bench-[0-9a-f]{32}$' -and
    -not ((Get-Item -LiteralPath $fixtureRoot).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Remove-Item -LiteralPath $resolvedFixture -Recurse -Force -ErrorAction Stop
}

$ReportFull = Join-Path $RepoRoot $ReportPath
[System.IO.File]::WriteAllLines($ReportFull, $Report, [System.Text.UTF8Encoding]::new($false))
Write-Host ""
Write-Host "Saved full report to: $ReportFull" -ForegroundColor Green
if ($failed -ne 0) {
    exit 1
}
