#!/usr/bin/env python3
"""Run prebuilt legacy-windows tests and Win7 smoke inside a Win7 SP1 x64 KVM VM."""

import io
import json
from pathlib import Path, PureWindowsPath
import shlex
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

REPO_NAME = "mcp-hookd"
TASK_NAME = "mcp-hookd-ci-win7"
BIN_NAME = "mcp-hookd.exe"
ENV_PREFIX = "HOOKD"
UNPRIV_TEST_NAME = "unprivileged"
UNPRIV_MIN_PASSED = 4

IMAGE = Path("./win7-sp1-ci.qcow2")
SUITE = Path("win7-suite")
PORT = 2227
USER = "ci"
PASS = "ci"
GUEST_LOGS_WIN = r"C:\ci-logs"
GUEST_LOGS_POSIX = "/c/ci-logs"
GUEST_CMD_WIN = r"C:\ci-run.cmd"
GUEST_CMD_POSIX = "/c/ci-run.cmd"
GUEST_PS1_WIN = r"C:\ci-run.ps1"
GUEST_PS1_POSIX = "/c/ci-run.ps1"
SSH_OPTS = [
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "PreferredAuthentications=password",
    "-o", "PubkeyAuthentication=no",
]


def wait_ssh_banner(proc, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise SystemExit(f"FAIL: QEMU exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=2) as sock:
                sock.settimeout(2)
                if sock.recv(64).startswith(b"SSH-2.0-"):
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit(f"FAIL: timed out waiting {timeout}s for SSH-2.0- banner on port {PORT}")


def pack_suite(tar_path):
    skip_top = {".git", "target", "win7-suite"}
    with tarfile.open(tar_path, "w") as tf:
        for entry in Path(".").iterdir():
            if entry.name in skip_top or entry.suffix == ".qcow2":
                continue
            tf.add(entry, arcname=entry.name)
        tf.add(SUITE / "target", arcname="target")
        tf.add(SUITE / "manifest.json", arcname="manifest.json")


def _ps_quote(value):
    return "'" + value.replace("'", "''") + "'"


def _build_guest_cmd(drive, win_ws):
    lines = [
        "@echo off",
        f'if not exist "{GUEST_LOGS_WIN}" mkdir "{GUEST_LOGS_WIN}"',
    ]
    if drive != "C":
        lines += [
            f"subst {drive}: /D >nul 2>&1",
            (
                f'subst {drive}: C:\\ || ('
                f'>"{GUEST_LOGS_WIN}\\run.exit.tmp" echo 1 & '
                f'move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul & '
                f"exit /b 1)"
            ),
        ]
    lines += [
        f'cd /d "{win_ws}" || ('
        f'>"{GUEST_LOGS_WIN}\\run.exit.tmp" echo 1 & '
        f'move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul & '
        f"exit /b 1)",
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{GUEST_PS1_WIN}"',
        'set "ps_rc=%ERRORLEVEL%"',
        f'if not exist "{GUEST_LOGS_WIN}\\run.exit" (',
        f'  >"{GUEST_LOGS_WIN}\\run.exit.tmp" echo %ps_rc%',
        f'  move /Y "{GUEST_LOGS_WIN}\\run.exit.tmp" "{GUEST_LOGS_WIN}\\run.exit" >nul',
        ")",
    ]
    return "\r\n".join(lines) + "\r\n"


def _build_guest_ps1(manifest, win_ws):
    entries = []
    unpriv_exes = []
    for item in manifest["executables"]:
        rel = item["rel_path"]
        kinds = item["kind"]
        if isinstance(kinds, str):
            kinds = [kinds]
        stem = Path(rel).stem
        exe_win = str(PureWindowsPath(win_ws) / PureWindowsPath(rel))
        if stem.partition("-")[0] == UNPRIV_TEST_NAME:
            unpriv_exes.append(exe_win)
            continue
        has_bin = "$true" if "bin" in kinds else "$false"
        has_test = "$true" if "test" in kinds else "$false"
        entries.append(
            "    @{ "
            f"Stem = {_ps_quote(stem)}; "
            f"Rel = {_ps_quote(rel)}; "
            f"Exe = {_ps_quote(exe_win)}; "
            f"HasBin = {has_bin}; "
            f"HasTest = {has_test} "
            "}"
        )
    if len(unpriv_exes) != 1:
        raise SystemExit(
            f"FAIL: expected exactly one {UNPRIV_TEST_NAME} test executable in manifest, "
            f"got {unpriv_exes}"
        )
    unpriv_exe = unpriv_exes[0]
    entries_block = ",\n".join(entries)
    rel_bin_win = f"target\\release\\{BIN_NAME}"

    return f"""$ErrorActionPreference = 'Continue'
$env:CI = 'true'
$gitPaths = @('C:\\Program Files\\Git\\bin', 'C:\\Program Files\\Git\\usr\\bin', 'C:\\Program Files\\Git\\cmd')
$env:PATH = (($gitPaths -join ';') + ';' + $env:PATH)

$logsDir = {_ps_quote(GUEST_LOGS_WIN)}
$mainLog = $logsDir + '\\ci-test.log'
$progressLog = $logsDir + '\\ci-progress.log'
$unprivLog = $logsDir + '\\ci-unprivileged.log'
$unprivExe = {_ps_quote(unpriv_exe)}
$exitTmp = $logsDir + '\\run.exit.tmp'
$exitFile = $logsDir + '\\run.exit'
$ws = {_ps_quote(str(win_ws))}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not (Test-Path -LiteralPath $logsDir)) {{
    New-Item -ItemType Directory -Path $logsDir | Out-Null
}}
Set-Location -LiteralPath $ws
[System.IO.File]::WriteAllText($mainLog, '', $utf8NoBom)
[System.IO.File]::WriteAllText($progressLog, '', $utf8NoBom)

function Write-LogLine([string]$line) {{
    $text = $line + "`r`n"
    [System.IO.File]::AppendAllText($mainLog, $text, $utf8NoBom)
    [System.IO.File]::AppendAllText($progressLog, $text, $utf8NoBom)
}}

function Invoke-WithTimeout([string]$cmdArgs, [int]$timeoutSec) {{
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = $cmdArgs
    $psi.WorkingDirectory = $ws
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $finished = $p.WaitForExit($timeoutSec * 1000)
    if (-not $finished) {{
        & taskkill /F /T /PID $p.Id 2>&1 | Out-Null
        return 124
    }}
    $p.WaitForExit()
    return [int]$p.ExitCode
}}

function Publish-Exit([int]$code) {{
    [System.IO.File]::WriteAllText($exitTmp, "$code`r`n", (New-Object System.Text.ASCIIEncoding))
    if (Test-Path -LiteralPath $exitFile) {{
        Remove-Item -LiteralPath $exitFile -Force
    }}
    [System.IO.File]::Move($exitTmp, $exitFile)
}}

$failed = 0
$binOk = $false
$testOk = $false

$executables = @(
{entries_block}
)

try {{
    foreach ($item in $executables) {{
        $stem = $item.Stem
        $logPath = $logsDir + '\\ci-' + $stem + '.log'
        Write-LogLine ('$ timeout 1200 ./' + $item.Rel)
        $cmdArgs = '/d /s /c ""' + $item.Exe + '" > "' + $logPath + '" 2>&1"'
        $rc = Invoke-WithTimeout -cmdArgs $cmdArgs -timeoutSec 1200
        if ($rc -eq 124) {{
            Write-LogLine ('TIMEOUT after 1200s (' + $stem + ')')
        }}
        $content = @()
        if (Test-Path -LiteralPath $logPath) {{
            $content = @(Get-Content -LiteralPath $logPath -ErrorAction SilentlyContinue)
            foreach ($line in $content) {{
                [System.IO.File]::AppendAllText($mainLog, $line + "`r`n", $utf8NoBom)
                if ($line -cmatch '^test result:') {{
                    [System.IO.File]::AppendAllText($progressLog, $line + "`r`n", $utf8NoBom)
                }}
            }}
        }}
        if ($rc -ne 0) {{
            $failed = 1
            foreach ($line in $content) {{
                [System.IO.File]::AppendAllText($progressLog, $line + "`r`n", $utf8NoBom)
            }}
        }}
        Write-LogLine ('exit ' + $rc + ' (' + $stem + ')')
        $passedMatch = $false
        $failedMatch = $false
        foreach ($line in $content) {{
            if ($line -cmatch '^test result: FAILED\\.') {{
                $failedMatch = $true
            }}
            if ($line -cmatch '^test result: ok\\. [1-9][0-9]* passed; 0 failed;') {{
                $passedMatch = $true
            }}
        }}
        if ($failedMatch -or (-not $passedMatch)) {{
            Write-LogLine ('FAIL: target ' + $stem + ' did not pass with 0 failed and no FAILED summary')
            $failed = 1
        }} else {{
            if ($item.HasBin) {{ $binOk = $true }}
            if ($item.HasTest) {{ $testOk = $true }}
        }}
    }}

    if ((-not $binOk) -or (-not $testOk)) {{
        Write-LogLine 'FAIL: prebuilt suite must pass nonzero binary unit and integration tests'
        $failed = 1
    }}

    Write-LogLine ('$ ' + {_ps_quote(rel_bin_win)} + ' --version')
    $smokeCmdArgs = '/d /s /c ""' + $ws + '\\' + {_ps_quote(rel_bin_win)} + '" --version > "' + $logsDir + '\\win7-smoke.log" 2>&1"'
    $smokeRc = Invoke-WithTimeout -cmdArgs $smokeCmdArgs -timeoutSec 120
    if (Test-Path -LiteralPath ($logsDir + '\\win7-smoke.log')) {{
        foreach ($line in @(Get-Content -LiteralPath ($logsDir + '\\win7-smoke.log') -ErrorAction SilentlyContinue)) {{
            Write-LogLine $line
        }}
    }}
    if ($smokeRc -ne 0) {{
        Write-LogLine ('FAIL: Win7 smoke --version exited ' + $smokeRc)
        $failed = 1
    }}

    Write-LogLine ('$ powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\\ci\\run-windows-unprivileged.ps1 -Bin ' + {_ps_quote(rel_bin_win)} + ' -TestBin ' + $unprivExe + ' -EnvPrefix ' + {_ps_quote(ENV_PREFIX)} + ' -MinPassed {UNPRIV_MIN_PASSED} -Log ' + $unprivLog)
    $unprivCmdArgs = '/d /s /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\\ci\\run-windows-unprivileged.ps1 -Bin "' + $ws + '\\' + {_ps_quote(rel_bin_win)} + '" -TestBin "' + $unprivExe + '" -EnvPrefix "' + {_ps_quote(ENV_PREFIX)} + '" -MinPassed {UNPRIV_MIN_PASSED} -Log "' + $unprivLog + '" > "' + $logsDir + '\\ci-unpriv-runner.log" 2>&1"'
    $unprivRc = Invoke-WithTimeout -cmdArgs $unprivCmdArgs -timeoutSec 360
    if ($unprivRc -eq 124) {{
        Write-LogLine 'TIMEOUT after 360s (win7-unprivileged)'
    }}
    $unprivRunnerLog = $logsDir + '\\ci-unpriv-runner.log'
    $unprivRunnerLines = @()
    if (Test-Path -LiteralPath $unprivRunnerLog) {{
        $unprivRunnerLines = @(Get-Content -LiteralPath $unprivRunnerLog -ErrorAction SilentlyContinue)
    }}
    $unprivLines = @()
    if (Test-Path -LiteralPath $unprivLog) {{
        $unprivLines = @(Get-Content -LiteralPath $unprivLog -ErrorAction SilentlyContinue)
        foreach ($line in $unprivLines) {{
            Write-LogLine $line
        }}
    }}
    $unprivHasPass = $false
    foreach ($line in $unprivRunnerLines) {{
        if ($line -cmatch '^PASS: unprivileged Windows contract tests passed') {{
            $unprivHasPass = $true
            break
        }}
    }}
    $unprivHasSummary = $false
    $unprivHasFailed = $false
    $unprivPassed = 0
    foreach ($line in $unprivLines) {{
        if ($line -cmatch '^test result: FAILED\\.') {{
            $unprivHasFailed = $true
        }}
        if ($line -cmatch '^test result: ok\\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;') {{
            $unprivHasSummary = $true
            $unprivPassed = [int]$Matches[1]
        }}
    }}
    $unprivFailed = $false
    if ($unprivRc -ne 0) {{
        Write-LogLine ('FAIL: Win7 unprivileged contract exited ' + $unprivRc)
        $unprivFailed = $true
    }}
    if (-not $unprivHasPass) {{
        Write-LogLine 'FAIL: Win7 unprivileged runner missing PASS line'
        $unprivFailed = $true
    }}
    if ($unprivHasFailed) {{
        Write-LogLine 'FAIL: Win7 unprivileged log contains test result: FAILED.'
        $unprivFailed = $true
    }}
    if ((-not $unprivHasSummary) -or ($unprivPassed -lt {UNPRIV_MIN_PASSED})) {{
        Write-LogLine ('FAIL: Win7 unprivileged log missing passing summary with >= {UNPRIV_MIN_PASSED} passed, 0 failed, 0 ignored (got ' + $unprivPassed + ')')
        $unprivFailed = $true
    }}
    if ($unprivFailed) {{
        foreach ($line in $unprivRunnerLines) {{
            Write-LogLine $line
        }}
        $failed = 1
    }}
}} catch {{
    Write-LogLine ('ERROR: ' + $_.Exception.Message)
    $failed = 1
}} finally {{
    Publish-Exit $failed
}}
exit $failed
"""


def build_guest_script(manifest):
    win_ws = PureWindowsPath(manifest["workspace"])
    drive = win_ws.drive.rstrip(":").upper()
    rest = "/".join(win_ws.parts[1:])
    if not drive or not rest:
        raise SystemExit(f"FAIL: invalid workspace path in manifest: {manifest['workspace']!r}")

    stage_posix = f"/c/{rest}"
    cmd_script = _build_guest_cmd(drive, win_ws)
    ps1_script = _build_guest_ps1(manifest, win_ws)

    lines = [
        "set -u",
        f"rm -rf {GUEST_LOGS_POSIX}",
        f"mkdir -p {GUEST_LOGS_POSIX} || exit 1",
        f"mkdir -p {shlex.quote(stage_posix)} || exit 1",
        f'tar -xf "$HOME/suite.tar" -C {shlex.quote(stage_posix)} || exit 1',
        f"cat <<'EOF_CMD' > {GUEST_CMD_POSIX}",
        cmd_script.rstrip("\n"),
        "EOF_CMD",
        f"cat <<'EOF_PS1' > {GUEST_PS1_POSIX}",
        ps1_script.rstrip("\n"),
        "EOF_PS1",
        "cleanup_task() {",
        f"  MSYS_NO_PATHCONV=1 schtasks /end /tn {TASK_NAME} >/dev/null 2>&1 || true",
        f"  MSYS_NO_PATHCONV=1 schtasks /delete /tn {TASK_NAME} /f >/dev/null 2>&1 || true",
        "}",
        "trap cleanup_task EXIT",
        (
            f'MSYS_NO_PATHCONV=1 schtasks /create /tn {TASK_NAME} '
            f'/tr "{GUEST_CMD_WIN}" /sc once /st 00:00 /ru SYSTEM /f || exit 1'
        ),
        f"MSYS_NO_PATHCONV=1 schtasks /run /tn {TASK_NAME} || exit 1",
        "seen=0",
        "stream_progress() {",
        f"  if [ -f {GUEST_LOGS_POSIX}/ci-progress.log ]; then",
        f"    total=$(wc -l < {GUEST_LOGS_POSIX}/ci-progress.log 2>/dev/null || echo 0)",
        "    total=${total// /}",
        '    if [ -n "$total" ] && [ "$total" -gt "$seen" ]; then',
        f'      sed -n "$((seen + 1)),${{total}}p" {GUEST_LOGS_POSIX}/ci-progress.log',
        "      seen=$total",
        "    fi",
        "  fi",
        "}",
        "waited=0",
        f'while [ ! -f {GUEST_LOGS_POSIX}/run.exit ] && [ "$waited" -lt 2500 ]; do',
        "  stream_progress",
        "  sleep 5",
        "  waited=$((waited + 5))",
        "done",
        "stream_progress",
        f"if [ ! -f {GUEST_LOGS_POSIX}/run.exit ]; then",
        '  echo "FAIL: scheduled task did not finish within 2500s"',
        f"  MSYS_NO_PATHCONV=1 schtasks /query /tn {TASK_NAME} /v /fo list || true",
        "  exit 1",
        "fi",
        f"rc=$(tr -d '\\r\\n ' < {GUEST_LOGS_POSIX}/run.exit)",
        'if [ -z "$rc" ]; then',
        '  echo "FAIL: empty exit code in run.exit"',
        "  exit 1",
        "fi",
        'exit "$rc"',
    ]
    return "\n".join(lines) + "\n"


def main():
    if not IMAGE.is_file():
        raise SystemExit(f"FAIL: missing image {IMAGE}")
    manifest = json.loads((SUITE / "manifest.json").read_text(encoding="utf-8"))
    if not manifest.get("executables"):
        raise SystemExit("FAIL: manifest.json contains no executables")

    qemu_cmd = [
        "qemu-system-x86_64", "-enable-kvm", "-machine", "pc", "-cpu", "host",
        "-smp", "4", "-m", "4096",
        "-drive", f"file={IMAGE},format=qcow2,if=ide",
        "-snapshot",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{PORT}-:22",
        "-device", "e1000,netdev=n0",
        "-display", "none",
    ]
    proc = subprocess.Popen(qemu_cmd)
    try:
        wait_ssh_banner(proc)
        guest_rc = 1
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "suite.tar"
            pack_suite(tar_path)
            subprocess.run(
                ["sshpass", "-p", PASS, "scp", "-P", str(PORT), *SSH_OPTS,
                 str(tar_path), f"{USER}@127.0.0.1:suite.tar"],
                check=True,
            )
            script = build_guest_script(manifest)
            try:
                res = subprocess.run(
                    ["sshpass", "-p", PASS, "ssh", "-p", str(PORT), *SSH_OPTS,
                     f"{USER}@127.0.0.1", "bash -s"],
                    input=script,
                    text=True,
                    timeout=2600,
                )
                guest_rc = res.returncode
            finally:
                try:
                    logs_res = subprocess.run(
                        ["sshpass", "-p", PASS, "ssh", "-p", str(PORT), *SSH_OPTS,
                         f"{USER}@127.0.0.1", "bash -s"],
                        input=f"tar -cf - -C {GUEST_LOGS_POSIX} .\n".encode("utf-8"),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                        timeout=60,
                    )
                    if logs_res.returncode == 0 and logs_res.stdout:
                        with tarfile.open(fileobj=io.BytesIO(logs_res.stdout), mode="r:") as tf:
                            tf.extractall(".", filter="data")
                    else:
                        print(
                            f"WARN: failed to retrieve ci-logs (exit {logs_res.returncode}): "
                            f"{logs_res.stderr.decode('utf-8', errors='replace').strip()}",
                            file=sys.stderr,
                        )
                except subprocess.TimeoutExpired:
                    print(
                        "WARN: timed out retrieving ci-logs from Win7 guest after 60s",
                        file=sys.stderr,
                    )
                except tarfile.TarError as err:
                    print(f"WARN: failed to extract ci-logs archive: {err}", file=sys.stderr)
        if guest_rc != 0:
            raise SystemExit(f"FAIL: Win7 KVM suite exited {guest_rc}")
        print(f"PASS: Win7 SP1 KVM suite and smoke completed for {REPO_NAME}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=15)


if __name__ == "__main__":
    main()
