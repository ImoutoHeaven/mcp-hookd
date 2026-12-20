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

CI = Path(__file__).resolve().parent


def _load_module(name, filename):
    path = CI / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Tier3Tests(unittest.TestCase):
    def test_prebuilt_runs_unit_and_integration_and_excludes_unprivileged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "mcp-hookd")
            root.mkdir(parents=True)
            artifacts = []
            for kind, stem in (
                ("bin", "mcp_hookd"),
                ("test", "acceptance"),
                ("test", "unprivileged"),
            ):
                exe = root / f"{stem}-abc"
                if stem == "unprivileged":
                    exe.write_text("#!/bin/sh\necho 'should be excluded'\nexit 1\n")
                else:
                    exe.write_text(
                        "#!/bin/sh\n[ \"$#\" = 0 ] || exit 1\n"
                        "echo 'test result: ok. 1 passed; 0 failed;'\n"
                    )
                exe.chmod(0o755)
                artifacts.append(
                    json.dumps(
                        {
                            "reason": "compiler-artifact",
                            "target": {"kind": [kind]},
                            "profile": {"test": True},
                            "executable": str(exe),
                        }
                    )
                )
            artifacts.append(json.dumps({"reason": "build-finished", "success": True}))
            manifest = root / "artifacts.jsonl"
            manifest.write_text("\n".join(artifacts))
            command = [sys.executable, str(CI / "run-tests.py"), "--prebuilt", str(manifest)]
            res = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("should be excluded", res.stdout)

            # Fail when a test target passes 0 tests.
            acc = root / "acceptance-abc"
            acc.write_text("#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed;'\n")
            res_zero = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(res_zero.returncode, 0)
            self.assertIn("nonzero binary unit and integration tests", res_zero.stdout)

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
            "kernel": "3.10.0-1160.80.1.el7.x86_64",
            "selinux": "Enforcing",
            "df": "Filesystem Type 1K-blocks Used Available Use% Mounted on\n/dev/vda1 xfs 1 1 1 1% /",
            "bash": "GNU bash, version 4.2.46(2)-release",
        }
        self.assertEqual(runner.validate_guest_env(valid), [])
        self.assertTrue(runner.validate_guest_env(dict(valid, selinux="Permissive")))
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
        self.assertIn(r"^test result: FAILED\.", script)
        self.assertIn(r"^test result: ok\. [1-9][0-9]* passed; 0 failed;", script)

        with self.assertRaises(SystemExit):
            runner.build_guest_script(
                {
                    "workspace": r"D:\a\mcp-hookd\mcp-hookd",
                    "executables": [
                        {"rel_path": "target/debug/deps/mcp_hookd-1111.exe", "kind": ["bin"]},
                    ],
                }
            )

    def test_windows_unprivileged_launcher_exit_contract(self):
        ps1 = (CI / "run-windows-unprivileged.ps1").read_text(encoding="utf-8")
        self.assertIn("$exitCode = 0", ps1)
        self.assertIn("} catch {", ps1)
        self.assertIn("$exitCode = 1", ps1)
        self.assertIn("exit $exitCode", ps1)
        self.assertIn("exit 0", ps1)
        self.assertIn("^test result: FAILED\\.", ps1)
        self.assertIn("HOOKD_UNPRIV_SYMLINK_FILE", ps1.replace("${EnvPrefix}", "HOOKD"))
        self.assertIn("$prevEap = $ErrorActionPreference", ps1)
        self.assertIn("$ErrorActionPreference = $prevEap", ps1)
        self.assertNotIn('throw "FAIL: unprivileged Windows cleanup failed', ps1)

    def test_unix_unprivileged_script_syntax(self):
        script = CI / "run-unix-unprivileged.sh"
        res = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
