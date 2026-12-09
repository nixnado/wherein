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

    Requirements on PATH: Rust (cargo, rustc), Git and Python 3. ripgrep (rg) is optional.

    Optional parameters:
        -Runs 15                Number of benchmark iterations (default: 15)
        -ExtraRepo C:\path      Optional real Git repository on your Windows machine to benchmark
        -ReportPath <file>      Output report file (default: windows-diagnostics-report.txt)

    Share the generated `windows-diagnostics-report.txt` back to update docs and tune Windows
    performance/confinement.
#>

param(
    [int]$Runs = 15,
    [string]$ExtraRepo = "",
    [string]$ReportPath = "windows-diagnostics-report.txt"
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
    Log-Line "python:        NOT FOUND (required for scripts/bench.py synthetic repo generation)"
}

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
    $tmpLog = Join-Path ([System.IO.Path]::GetTempPath()) "wherein-win-stdin.bin"
    $rawBytes = [System.Text.Encoding]::UTF8.GetBytes("test build output`r`n") + [byte[]](0xFF, 0xFE) + [System.Text.Encoding]::UTF8.GetBytes("`r`nsecret redaction ANSI escape codes private keys`r`n")
    [System.IO.File]::WriteAllBytes($tmpLog, $rawBytes)
    $stdinOut = cmd /c "`"$BinPath`" -C `"$RepoRoot`" --list 5 --json < `"$tmpLog`"" 2>&1 | Out-String
    $stdinExit = $LASTEXITCODE
    Remove-Item $tmpLog -ErrorAction SilentlyContinue
    Log-Line "Piped non-UTF8 CRLF stdin --list 5 --json: exit=$stdinExit"
    if ($stdinExit -eq 0) {
        Log-Line ($stdinOut.TrimEnd())
    } else {
        Log-Line "FAILED: $stdinOut"
        $failed++
    }
}

Write-Section "4. Synthetic Benchmarks (CLI + git-others + ripgrep + Peak RSS)"
$Dir5k = Join-Path ([System.IO.Path]::GetTempPath()) "wherein-bench-5k"
$Dir2k = Join-Path ([System.IO.Path]::GetTempPath()) "wherein-bench-2k-dense"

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
} else {
    Log-Line "Skipping scripts/bench.py (Python 3 or release binary missing)."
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

Write-Section "Summary"
Log-Line "Failed steps: $failed"
$ReportFull = Join-Path $RepoRoot $ReportPath
[System.IO.File]::WriteAllLines($ReportFull, $Report, [System.Text.UTF8Encoding]::new($false))
Write-Host ""
Write-Host "Saved full report to: $ReportFull" -ForegroundColor Green
if ($failed -ne 0) {
    exit 1
}
