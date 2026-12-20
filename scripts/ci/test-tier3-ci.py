"""Regression checks for the prebuilt Linux test gate, unprivileged launchers, and Win7 PE gate."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CI = Path(__file__).resolve().parent


def _load_module(name, filename):
    path = CI / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Tier3Tests(unittest.TestCase):
    def test_test_targets_match_crates(self):
        runner = _load_module("run_tests", "run-tests.py")
        self.assertEqual(runner.TEST_TARGETS, {p.stem for p in (CI.parents[1] / "tests").glob("*.rs")})
        self.assertEqual(runner.target_stem(r"D:\suite\test-name-aaaa.exe"), "test-name")
        self.assertEqual(runner.target_stem("test-name"), "test-name")

    def test_prebuilt_runs_every_target_except_unprivileged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = []
            for kind, name in (
                ("bin", "mcp_hookd-111"),
                ("lib", "mcp_hookd-222"),
                ("test", "acceptance-abc"),
                ("test", "unprivileged-def"),
            ):
                exe = root / name
                exe.write_text("#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n")
                exe.chmod(0o755)
                artifacts.append(json.dumps({
                    "reason": "compiler-artifact",
                    "target": {"kind": [kind]},
                    "profile": {"test": True},
                    "executable": str(exe),
                }))
            artifacts.append(json.dumps({"reason": "build-finished", "success": True}))
            manifest = root / "artifacts.jsonl"

            def run(records, *extra):
                manifest.write_text("\n".join(records))
                return subprocess.run(
                    [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest), *extra],
                    cwd=root, capture_output=True, text=True,
                )

            res = run(artifacts)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(res.stdout.count("test result: ok."), 3)
            self.assertNotIn("unprivileged-def", res.stdout)
            for excluded, remaining in (("acceptance", 2), ("mcp_hookd", 1)):
                with self.subTest(excluded=excluded):
                    subset = run(artifacts, "--exclude-test", excluded)
                    self.assertNotEqual(subset.returncode, 0)
                    self.assertIn("binary unit and integration tests", subset.stdout)
                    self.assertEqual(subset.stdout.count("test result: ok."), remaining)
                    self.assertNotIn("unprivileged-def", subset.stdout)
            for i in range(len(artifacts)):
                with self.subTest(missing=i):
                    self.assertNotEqual(run(artifacts[:i] + artifacts[i+1:]).returncode, 0)
            self.assertNotEqual(run(["incomplete line"] + artifacts).returncode, 0)
            self.assertNotEqual(run(artifacts * 2).returncode, 0)
            (root / "mcp_hookd-222").write_text("#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored;'\n")
            self.assertNotEqual(run(artifacts).returncode, 0)

    def test_native_exit_zero_requires_clean_logs_and_keeps_filters(self):
        runner = _load_module("run_tests", "run-tests.py")
        suite = {"mcp_hookd-111": ["lib"], "mcp_hookd-222": ["bin"],
                 "acceptance-abc": ["test"], "unprivileged-def": ["test"]}
        ok = "test result: ok. 1 passed; 0 failed; 0 ignored;\n"
        zero = ok.replace("1 passed", "0 passed")

        def run_target(command, timeout, env, log_path, handle):
            if command[0] == "cargo":
                self.assertEqual(command[:4], ["cargo", "test", "--locked", "--doc"])
                text = zero
            else:
                text = current if command[0] == "acceptance-abc" else ok
            Path(log_path).write_text(text)
            return 0

        with tempfile.TemporaryDirectory() as tmp, patch.object(runner, "test_executables", return_value=suite), \
                patch.object(runner, "run_target", side_effect=run_target), contextlib.redirect_stdout(io.StringIO()):
            args = ["run-tests.py", "--log-dir", tmp]
            with patch.object(sys, "argv", args):
                current = ok
                runner.main()
                for current in ("", zero, ok * 2, ok + "panicked at", "test result: FAILED.\n" + ok,
                                ok.replace("0 ignored", "1 ignored"), ok.replace("0 failed", "1 failed")):
                    with self.subTest(log=current), self.assertRaises(SystemExit):
                        runner.main()
            with patch.object(sys, "argv", args + ["--only", "acceptance", "--", "filtered"]):
                current = zero
                runner.main()

            for flag in ("--list", "--help"):
                with patch.object(sys, "argv", args + ["--only", "acceptance", "--", flag]):
                    current = "listing without summary"
                    runner.main()
            with patch.object(sys, "argv", args + ["--only", "unprivileged"]), self.assertRaises(SystemExit):
                runner.main()

    def test_run_tests_find_test(self):
        run_tests = CI / "run-tests.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lines = [
                json.dumps(
                    {
                        "reason": "compiler-artifact",
                        "target": {"kind": ["bin"]},
                        "profile": {"test": True},
                        "executable": str(root / "mcp_hookd-1111"),
                    }
                ),
                json.dumps(
                    {
                        "reason": "compiler-artifact",
                        "target": {"kind": ["test"]},
                        "profile": {"test": True},
                        "executable": str(root / "unprivileged-2222"),
                    }
                ),
                json.dumps({"reason": "build-finished", "success": True}),
            ]
            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cmd = [sys.executable, str(run_tests), "--prebuilt", str(manifest), "--find-test"]
            ok = subprocess.run(cmd + ["unprivileged"], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(ok.stdout.strip(), str(root / "unprivileged-2222"))
            missing = subprocess.run(cmd + ["nope"], capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)

    def test_win7_pe_requires_x64_and_both_6x_versions(self):
        check = runpy.run_path(str(CI / "check-win7-imports.py"))["check"]
        with tempfile.TemporaryDirectory() as tmp:
            exe, allow = Path(tmp, "fixture.exe"), Path(tmp, "exports.txt")
            allow.write_text("")
            data = bytearray(200)
            data[0:2] = b"MZ"
            struct.pack_into("<I", data, 60, 64)
            data[64:68] = b"PE\0\0"
            struct.pack_into("<H", data, 84, 112)
            struct.pack_into("<H", data, 88, 0x20B)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                for os_ver, sub_ver, expected in [
                    ((6, 0), (6, 1), 0),
                    ((6, 1), (6, 0), 0),
                    ((5, 2), (6, 1), 1),
                    ((6, 2), (6, 1), 1),
                    ((6, 1), (5, 1), 1),
                ]:
                    struct.pack_into("<H", data, 68, 0x8664)
                    struct.pack_into("<2H", data, 128, *os_ver)
                    struct.pack_into("<2H", data, 136, *sub_ver)
                    exe.write_bytes(data)
                    self.assertEqual(check(exe, allow), expected)
                struct.pack_into("<H", data, 68, 0xAA64)
                exe.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "expected AMD64"):
                    check(exe, allow)

    def test_seccomp_linux_310_contract(self):
        profile = json.loads((CI / "seccomp-linux-3.10.json").read_text(encoding="utf-8"))
        enosys = set()
        for rule in profile["syscalls"]:
            if rule.get("action") == "SCMP_ACT_ERRNO" and rule.get("errnoRet") == 38:
                enosys.update(rule.get("names", ()))
        required = {
            "pidfd_open",
            "pidfd_send_signal",
            "renameat2",
            "openat2",
            "close_range",
            "clone3",
            "faccessat2",
            "memfd_create",
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "copy_file_range",
        }
        self.assertTrue(required <= enosys, f"missing ENOSYS syscalls: {sorted(required - enosys)}")
        self.assertNotIn("statx", enosys)
        self.assertNotIn("getrandom", enosys)

    def test_centos7_guest_env_and_provision_syntax(self):
        runner = _load_module("run_centos7_kvm_suite", "run-centos7-kvm-suite.py")
        valid = {
            "release": "CentOS Linux release 7.9.2009 (Core)",
            "glibc": "glibc 2.17",
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 1 1 1 1% /",
            "bash": "GNU bash, version 4.2.46(2)-release",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
        self.assertTrue(runner.validate_guest_env(dict(valid, selinux="Permissive")))
        self.assertTrue(runner.validate_guest_env(dict(valid, glibc="glibc 2.18")))
        self.assertTrue(runner.validate_guest_env(dict(valid, release="CentOS Linux release 7.8.2003 (Core)")))
        smoke = runner.build_smoke_cmd("/tmp/work", "/tmp/lib")
        self.assertIn("initialize_native_tls_client", smoke)
        self.assertIn("SSL_CERT_FILE", smoke)
        subprocess.run(["bash", "-n"], input=smoke, text=True, check=True)
        res = subprocess.run(
            ["bash", "-n"], input=runner.build_provision_script(), text=True, capture_output=True
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_win7_guest_script_contract(self):
        runner = _load_module("run_win7_kvm_suite", "run-win7-kvm-suite.py")
        manifest = {
            "workspace": r"D:\a\mcp-hookd\mcp-hookd",
            "executables": [
                {"rel_path": "target/debug/deps/mcp_hookd-1111.exe", "kind": ["bin"]},
                {"rel_path": "target/debug/deps/mcp_hookd-aaaa.exe", "kind": ["lib"]},
                {"rel_path": "target/debug/deps/acceptance-2222.exe", "kind": ["test"]},
                {"rel_path": "target/debug/deps/unprivileged-3333.exe", "kind": ["test"]},
            ],
        }
        script = runner.build_guest_script(manifest)
        self.assertIn("run-windows-unprivileged.ps1", script)
        self.assertIn("HOOKD", script)
        self.assertIn(r"target\release\mcp-hookd.exe", script)
        self.assertIn(r"D:\a\mcp-hookd\mcp-hookd\target\debug\deps\unprivileged-3333.exe", script)
        self.assertIn("mcp-hookd-ci-win7", script)
        self.assertIn("^PASS: unprivileged Windows contract tests passed", script)
        self.assertIn(r"^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;", script)
        self.assertIn(r"panicked at|test result: FAILED\.", script)
        self.assertNotIn("%ps_rc%", script)
        self.assertIn(r"run.exit.tmp" + '" echo 1', script)
        self.assertIn("schtasks /delete /tn mcp-hookd-ci-win7 /f || exit 1", script)
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        for exe in manifest["executables"]:
            reduced = [item for item in manifest["executables"] if item != exe]
            with self.subTest(missing=exe), self.assertRaises(SystemExit):
                runner.build_guest_script(dict(manifest, executables=reduced))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("ci-test.log", "ci-progress.log", "win7-smoke.log"):
                (root / name).write_text("completed")
            (root / "run.exit").write_text("0\n")
            (root / "ci-unpriv-runner.log").write_text("PASS: unprivileged Windows contract tests passed")
            ok = "test result: ok. 1 passed; 0 failed; 0 ignored;\n"
            for name in ("mcp_hookd-1111", "mcp_hookd-aaaa", "acceptance-2222"):
                (root / f"ci-{name}.log").write_text(ok)
            contracts = "".join(f"test case_{i} ... ok\n" for i in range(4))
            unpriv = root / "ci-unprivileged.log"
            unpriv.write_text(contracts + ok.replace("1 passed", "4 passed"))
            runner.audit_guest_logs(root, manifest)
            target = root / "ci-mcp_hookd-aaaa.log"
            for bad in ("", ok * 2, ok + "panicked at", ok.replace("1 passed", "0 passed")):
                target.write_text(bad)
                with self.assertRaises(SystemExit):
                    runner.audit_guest_logs(root, manifest)
            target.unlink()
            with self.assertRaises((FileNotFoundError, SystemExit)):
                runner.audit_guest_logs(root, manifest)
            target.write_text(ok)
            unpriv.write_text(unpriv.read_text().replace("case_0", "win7_ole32_thunk::unit"))
            with self.assertRaises(SystemExit):
                runner.audit_guest_logs(root, manifest)

    def test_windows_unprivileged_launcher_exit_contract(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$exitCode = 0", ps1)
        self.assertIn("} catch {", ps1)
        self.assertIn("$exitCode = 1", ps1)
        self.assertIn("exit $exitCode", ps1)
        self.assertIn("exit 0", ps1)
        self.assertIn("test result: FAILED\\.", ps1)
        self.assertIn("HOOKD_UNPRIV_SYMLINK_FILE", ps1.replace("${EnvPrefix}", "HOOKD"))
        for required in ("_UNPRIV_SID", "Win32_UserProfile", "Remove-CimInstance", "Win32_UserAccount",
                         "Assert-Fixture $foreignDir", "Assert-Fixture $stickyDir", "panicked at",
                         "win7_ole32_thunk::", "/setowner", "(OI)(CI)(WD,AD,WEA,WA)",
                         "ProfilesDirectory", "$unregistered -and $observed -and $directory"):
            self.assertIn(required, ps1)
        self.assertNotIn('throw "FAIL: unprivileged Windows cleanup failed', ps1)

    def test_windows_user_certificate_store_and_win7_policy(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        setup, policy, launch = ps1.split("    if ($useScheduledTask) {")
        self.assertIn("[Environment]::OSVersion.Version -lt [Version]'6.2'", setup)
        self.assertNotIn("Invoke-Checked 'secedit.exe'", setup)
        self.assertIn("secedit /configure (grant)", policy.split("\n    }", 1)[0])
        self.assertIn("if ($policyModified) {", launch)
        self.assertIn("secedit /configure (restore)", launch.split("if ($policyModified) {")[1])
        scheduled, desktop = launch.split("\n    } else {", 1)
        self.assertIn("schtasks /run", scheduled)
        self.assertIn("$start.LoadUserProfile = $true", desktop)
        self.assertNotIn("$start.LoadUserProfile = $false", desktop)
        self.assertLess(desktop.index("$process.Dispose()"), desktop.index("Remove-TestProfile $sid"))
        self.assertIn("exit /b %rc%", policy)
        for required in ("System.Diagnostics.ProcessStartInfo",
                         ".UseShellExecute = $false", ".UserName = $userName",
                         ".WaitForExit(300000)", ".WaitForExit(10000)", "$launcherExit -ne $rc",
                         "$process.Dispose()", "$secret.Dispose()", "$start.EnvironmentVariables.Clear()"):
            self.assertIn(required, ps1)
        self.assertNotIn("reg.exe unload", ps1.lower())

    def test_unix_unprivileged_script_syntax(self):
        script = CI / "run-unix-unprivileged.sh"
        res = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
