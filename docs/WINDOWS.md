# Running wherein on Windows and sending back the results

This guide is for checking `wherein` on a Windows computer. You run one script. It builds the
project, runs every test, measures how fast `wherein` is, and saves everything in one text file.
You send that file back, and it is used to fix anything Windows-specific and to publish Windows
numbers next to the macOS and Linux ones.

You do not need to know Rust. Plan for about 30 minutes the first time, mostly installing tools.

## What "covered on Windows" means

The project can say it supports Windows once all of these are true:

1. **It builds and every test passes on Windows.** GitHub's CI already does this on every push
   (`windows-latest`). The script below does it on your own computer, and the **Windows
   benchmark** workflow does it on a GitHub machine (see the next section).
2. **The security tests pass on Windows.** They are part of the test run. They include checks that
   `wherein` never reads through links or junctions out of the project.
3. **There are measured Windows numbers.** The script measures speed and memory on test projects it
   creates, and on a real project of yours if you name one.

The script covers all three. Your report is what turns point 3 into published numbers.

## No Windows computer at hand? Run it on GitHub

GitHub can run the same script on one of its own Windows machines:

1. Push the code to GitHub.
2. Open the repository on github.com and click **Actions**.
3. Choose **Windows benchmark** in the list on the left.
4. Click **Run workflow**, keep the suggested values, and click the green **Run workflow** button.
5. Wait about 20 minutes. Open the finished run: the whole report is shown on its summary page, and
   the file `windows-diagnostics-report` can be downloaded under **Artifacts**.

By default it also measures a fixed version of ripgrep's source code as the real project, so runs
can be compared with each other.

This proves that the build, the tests and the security checks pass on Windows, and it gives
numbers for an x86 Windows machine. GitHub's machines are shared, though, and their speed changes
from run to run. So publish speed numbers measured on a real computer (the steps below), and use
the GitHub run as a check that Windows works and to spot big changes.

## Step 1: Install the tools (one time only)

Open **PowerShell** (Start menu, type "PowerShell", press Enter) and paste these lines one at a
time. `winget` comes with Windows 10 and 11.

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

```powershell
winget install --id Rustlang.Rustup
```

```powershell
winget install --id Git.Git
```

```powershell
winget install --id Python.Python.3.12
```

Optional (it adds a comparison against ripgrep, a popular search tool):

```powershell
winget install --id BurntSushi.ripgrep.MSVC
```

What these are:

- **Build Tools**: the Microsoft compiler that Rust needs on Windows. It is large (a few GB) and
  takes a while.
- **Rustup**: installs Rust.
- **Git**: `wherein` uses it to list a project's files.
- **Python**: runs the benchmark script.

**Close PowerShell and open a new one**, so it finds the new tools. Then check them:

```powershell
cargo --version; git --version; py -3 --version
```

Each line should print a version number. Rust must be 1.98 or newer. If it is older, run:

```powershell
rustup update
```

## Step 2: Copy the project to the Windows computer

The script has to test **the same code** you have on your Mac. Choose one way.

**Way A, if the latest changes are committed and pushed.** In PowerShell:

```powershell
git clone https://github.com/nixnado/wherein C:\src\wherein
```

**Way B, if there are changes not committed yet** (true at the time of writing). On the Mac, make
a zip of the project folder without its build output, which is large and only works on a Mac:

```bash
cd ~/github && zip -qr ~/Desktop/wherein.zip wherein -x 'wherein/target/*'
```

Copy `wherein.zip` to the Windows computer (USB stick, cloud drive or email) and unzip it to
`C:\src\wherein`. The zip includes the hidden `.git` folder, which the script needs.

A short folder such as `C:\src\wherein` avoids problems with long paths on Windows.

## Step 3: Get the computer ready

Speed numbers are only useful if they are measured fairly:

- **Plug in the charger.** On battery, Windows slows the processor down.
- **Set power mode to "Best performance"**: Settings > System > Power & battery > Power mode.
- **Close heavy apps**: browsers with many tabs, video calls, games, large downloads.
- **Do not turn off antivirus.** Microsoft Defender checks every file that is opened, which slows
  down every tool that reads many files. That is part of real Windows performance, and the report
  records how Defender is set up.

## Step 4: Run the script

In PowerShell:

```powershell
cd C:\src\wherein
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows_check.ps1
```

`-ExecutionPolicy Bypass` only lets this one script run. It does not change any setting.

**Better: also measure a real project.** Give the script any Git project you have on that computer.
If you do not have one, download a well-known open source project first:

```powershell
git clone https://github.com/BurntSushi/ripgrep C:\src\ripgrep
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows_check.ps1 -ExtraRepo C:\src\ripgrep
```

**Optional: run PowerShell as administrator** (right-click PowerShell > "Run as administrator").
Then the report can also say whether Defender skips the project folder, and you can pass
`-Trace` to capture a Windows Performance Recorder (WPR) ETW trace (`wherein-trace.etl`, CPU +
FileIO — the Windows equivalent of `perf` + `strace`) around the 5,000-file benchmark. Everything
else works without it.

The first run takes 10 to 20 minutes, because it compiles everything. You will see each step
scroll past. At the end it says:

```
Saved full report to: C:\src\wherein\windows-diagnostics-report.txt
```

Seeing `Failed steps: 0` means everything passed. If the number is higher, still send the report:
the failures are exactly what needs fixing.

## Step 5: Send back the report

Send the file `windows-diagnostics-report.txt` from the project folder. Paste it into the chat or
attach it. If you ran the script twice, send both reports.

**What the report contains:**

- **Your computer**: Windows version, processor, memory, disk type, power settings, Defender and
  Git settings.
- **The code**: the Git commit of the code tested and how many files were changed from it.
- **Results**: the result of every build and test step.
- **Speed**: timings, memory use, and how `wherein` compares with `git` and `ripgrep`.

It also contains folder paths, which may include your Windows user name. Edit those out before
sending if you prefer; nothing else depends on them.

## What happens with the report

From the report, the following get done:

- every Windows failure gets fixed, with a test that would have caught it;
- Windows numbers get added to `README.md` and `docs/COMPARISON.md`, next to macOS and Linux, with
  the machine they were measured on;
- if Windows turns out much slower somewhere, for example opening files or running Git, it gets
  measured more closely and improved.

## If something goes wrong

| What you see | What to do |
|---|---|
| `cargo`, `git` or `py` "is not recognized" | Close PowerShell and open a new one. If it still fails, run that tool's install line from Step 1 again. |
| `linker 'link.exe' not found` | The script tries to load `vcvars64.bat` automatically. If it still fails, install Visual Studio Build Tools with the C++ workload (Step 1), then open a new PowerShell. |
| `An Application Control policy has blocked this file (os error 4551)` | Windows Smart App Control is **On** and blocks freshly compiled Cargo build scripts (`build_script_build.exe`) and binaries. Either use the **Windows benchmark** GitHub workflow (no local change needed) or disable Smart App Control if you intend to compile Rust on this PC. |
| `running scripts is disabled on this system` | Use the full line from Step 4, including `-ExecutionPolicy Bypass`. |
| `python: not installed` in the report | Optional: the script falls back to its built-in PowerShell generator and benchmark runner. Install Python (Step 1) if you want `scripts/bench.py` directly. |
| `requires rustc 1.98` | Run `rustup update`. |
| Errors about long file names | Move the project to a short folder such as `C:\src\wherein`. |
| Very slow speed numbers | Check the charger and power mode (Step 3), then run the script again and send both reports. |

Any other error: send the report anyway. It records the error.
