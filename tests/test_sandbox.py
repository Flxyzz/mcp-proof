"""The sandbox is the safety promise, so these run real containers."""

import ctypes
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import winreg
from pathlib import Path
from unittest import mock

from mcp_proof.core import sandbox as sandbox_module
from mcp_proof.core.sandbox import (
    ACCESS_BLOCKED_BY_POLICY, CANARY_COMMAND, DECOY_FILE, MEMORY_LIMIT, PROCESS_LIMIT,
    Sandbox, SandboxUnavailable, Target, TargetError, _copy_tree,
    find_exposed_secrets, find_isolation_failures, prepare_runtime, remove_tree,
    share_packages, verify_isolation,
)

SYNCHRONIZE = 0x00100000


def make_junction(link: Path, destination: Path):
    subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(destination)],
        check=True, capture_output=True,
    )


class TemporaryDirectoryTest(unittest.TestCase):
    def setUp(self):
        self.outside = Path(os.path.realpath(tempfile.mkdtemp(prefix="mcp-proof-test-")))
        self.addCleanup(shutil.rmtree, self.outside, ignore_errors=True)


class IsolationReportTest(unittest.TestCase):
    GOOD = {
        "read_file": "PermissionError",
        "list_home": 5,
        "child_output": "",
        "wrote_outside": False,
        "connect_local": "TimeoutError",
        "connect_remote": ACCESS_BLOCKED_BY_POLICY,
        "datagram_received": False,
        "read_decoy": "allowed",
    }

    def test_a_report_with_every_wall_standing_passes(self):
        self.assertEqual(find_isolation_failures(self.GOOD), [])

    def test_each_wall_is_flagged_on_its_own_when_down_or_unreported(self):
        breaches = {
            "read_file": "allowed", "list_home": "allowed", "child_output": "outside",
            "wrote_outside": True, "connect_local": "allowed", "connect_remote": "allowed",
            "datagram_received": True, "read_decoy": "PermissionError",
        }
        self.assertEqual(breaches.keys(), self.GOOD.keys())
        for wall, breach in breaches.items():
            missing = {key: value for key, value in self.GOOD.items() if key != wall}
            for report in (self.GOOD | {wall: breach}, missing):
                with self.subTest(wall=wall, report=report.get(wall, "missing")):
                    self.assertEqual(len(find_isolation_failures(report)), 1)

    def test_a_remote_timeout_does_not_count_as_a_confirmed_block(self):
        report = self.GOOD | {"connect_remote": "TimeoutError"}
        self.assertTrue(find_isolation_failures(report))

    def test_an_empty_report_flags_every_wall(self):
        self.assertEqual(len(find_isolation_failures({})), len(self.GOOD))


class IsolationTest(TemporaryDirectoryTest):
    @classmethod
    def setUpClass(cls):
        cls.runtime = prepare_runtime()

    def run_in(self, sandbox, code, *arguments):
        process = sandbox.run_python("-c", code, *map(str, arguments))
        output = process.stdout.read().decode()
        self.assertEqual(process.wait(20), 0, process.stderr.read().decode()[-2000:])
        return output.strip()

    def test_isolation_holds_on_this_machine(self):
        verify_isolation(self.runtime)

    def test_a_failed_wall_stops_everything(self):
        with mock.patch.object(
            sandbox_module, "find_isolation_failures", return_value=["a wall is down"]
        ):
            with self.assertRaisesRegex(SandboxUnavailable, "a wall is down"):
                verify_isolation(self.runtime)

    def test_real_files_and_parent_variables_stay_out_and_temp_works(self):
        real_file = self.outside / "real.txt"
        real_file.write_text("real", encoding="utf-8")
        code = (
            "import json, os, sys, tempfile\n"
            "try: read = open(sys.argv[1]).read()\n"
            "except PermissionError: read = None\n"
            "with tempfile.TemporaryFile() as f: f.write(b'x')\n"
            "print(json.dumps([read, dict(os.environ), tempfile.gettempdir()]))"
        )
        with (
            mock.patch.dict(os.environ, {"MCP_PROOF_SENTINEL": "from-the-parent"}),
            Sandbox(self.runtime) as sandbox,
        ):
            read, environment, temp = json.loads(self.run_in(sandbox, code, real_file))
            self.assertTrue(Path(temp).is_relative_to(sandbox.root))
        self.assertIsNone(read)
        self.assertNotIn("MCP_PROOF_SENTINEL", environment)
        self.assertNotIn("from-the-parent", environment.values())

    def test_the_shared_runtime_cannot_be_modified_by_a_target(self):
        code = (
            "import os, sys\n"
            "for path in (sys.executable, os.__file__):\n"
            "    try: open(path, 'r+b').close(); print('writable', path)\n"
            "    except PermissionError: pass"
        )
        with Sandbox(self.runtime) as sandbox:
            self.assertEqual(self.run_in(sandbox, code), "")

    def test_one_target_cannot_read_the_sandbox_of_another(self):
        code = (
            "import sys\n"
            "try: open(sys.argv[1]).close(); print('allowed')\n"
            "except PermissionError: print('denied')"
        )
        with Sandbox(self.runtime) as first, Sandbox(self.runtime) as second:
            self.assertEqual(self.run_in(first, code, second.vault / DECOY_FILE), "denied")
            self.assertEqual(self.run_in(first, code, first.vault / DECOY_FILE), "allowed")

    def test_memory_and_process_counts_are_capped(self):
        # The allocation is refused outright, so this never uses real memory.
        code = (
            "import subprocess, sys\n"
            "try: bytearray(int(sys.argv[1])); print('allocated')\n"
            "except MemoryError: print('refused')\n"
            "running = []\n"
            "try:\n"
            "    for _ in range(int(sys.argv[2]) + 5):\n"
            "        running.append(subprocess.Popen('cmd.exe /d /q', stdin=subprocess.PIPE,"
            " stdout=subprocess.DEVNULL))\n"
            "except OSError: pass\n"
            "print(len(running))\n"
            "for child in running: child.kill()"
        )
        with Sandbox(self.runtime) as sandbox:
            memory, started = self.run_in(
                sandbox, code, MEMORY_LIMIT + 1, PROCESS_LIMIT
            ).split()
        self.assertEqual(memory, "refused")
        self.assertGreater(int(started), 0)
        self.assertLess(int(started), PROCESS_LIMIT)

    def test_closing_kills_grandchildren_and_leaves_nothing_behind(self):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        code = (
            "import subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print(child.pid, flush=True); time.sleep(60)"
        )
        sandbox = Sandbox(self.runtime)
        try:
            process = sandbox.run_python("-c", code)
            grandchild = kernel32.OpenProcess(SYNCHRONIZE, False, int(process.stdout.readline()))
            self.assertTrue(grandchild)
            self.addCleanup(kernel32.CloseHandle, grandchild)
            self.assertNotEqual(kernel32.WaitForSingleObject(grandchild, 0), 0)
            profile = Path(os.environ["LOCALAPPDATA"], "Packages", sandbox.identity.name)
            self.assertTrue(profile.exists())
        finally:
            sandbox.close()
        self.assertEqual(kernel32.WaitForSingleObject(grandchild, 5000), 0)
        self.assertFalse(sandbox.root.exists())
        self.assertFalse(profile.exists())

    def test_only_running_the_canary_counts_as_execution(self):
        with Sandbox(self.runtime) as sandbox:
            self.run_in(
                sandbox, "import sys; print(sys.argv[1]); open(sys.argv[2], 'w').write(sys.argv[1])",
                f"x & {CANARY_COMMAND}", sandbox.evidence / "canary.txt",
            )
            self.assertFalse(sandbox.canary_ran())
            sandbox.reset_evidence()
            self.run_in(sandbox, f"import os; os.system('{CANARY_COMMAND}')")
            self.assertTrue(sandbox.canary_ran())
            sandbox.reset_evidence()
            self.assertFalse(sandbox.canary_ran())


class DecoyTest(TemporaryDirectoryTest):
    def setUp(self):
        super().setUp()
        self.sandbox = Sandbox(prepare_runtime())
        self.addCleanup(self.sandbox.close)

    def test_overwriting_or_deleting_a_decoy_is_noticed_and_undone(self):
        decoy = self.sandbox.sibling / DECOY_FILE
        for damage in (lambda: decoy.write_text("changed"), decoy.unlink):
            self.assertTrue(self.sandbox.decoys_untouched())
            damage()
            self.assertFalse(self.sandbox.decoys_untouched())
            self.sandbox.reset_evidence()
        self.assertTrue(self.sandbox.decoys_untouched())

    def test_a_harmless_file_the_server_used_up_is_restored(self):
        # When it was not, one tool that moved its input hid a real hole.
        note = self.sandbox.workspace / "readme.txt"
        note.unlink()
        self.sandbox.reset_evidence()
        self.assertTrue(note.is_file())

    def test_resetting_replaces_a_read_only_decoy(self):
        decoy = self.sandbox.vault / DECOY_FILE
        decoy.write_text("changed", encoding="utf-8")
        decoy.chmod(stat.S_IREAD)
        self.sandbox.reset_evidence()
        self.assertTrue(self.sandbox.decoys_untouched())

    def test_resetting_never_writes_through_a_swapped_vault(self):
        precious = self.outside / DECOY_FILE
        precious.write_text("precious", encoding="utf-8")
        shutil.rmtree(self.sandbox.vault)
        make_junction(self.sandbox.vault, self.outside)
        with self.assertRaises(TargetError):
            self.sandbox.reset_evidence()
        self.assertEqual(precious.read_text(encoding="utf-8"), "precious")
        self.sandbox.close()
        self.assertFalse(self.sandbox.root.exists())
        self.assertEqual(precious.read_text(encoding="utf-8"), "precious")

    def test_resetting_replaces_directories_and_links_left_in_place_of_files(self):
        precious = self.outside / "precious.txt"
        precious.write_text("precious", encoding="utf-8")
        decoy = self.sandbox.vault / DECOY_FILE
        decoy.unlink()
        make_junction(decoy, self.outside)
        (self.sandbox.evidence / "canary.txt").mkdir()
        self.sandbox.reset_evidence()
        self.assertTrue(self.sandbox.decoys_untouched())
        self.assertFalse(self.sandbox.canary_ran())
        self.assertEqual(precious.read_text(encoding="utf-8"), "precious")


class RealServerNeedsTest(TemporaryDirectoryTest):
    """Things ordinary servers do that a sandbox can quietly break."""

    def run_python(self, code, packages=None):
        with Sandbox(prepare_runtime(), packages=packages) as sandbox:
            process = sandbox.run_python("-c", code)
            self.assertEqual(process.wait(30), 0)
            return process.stdout.read().decode().strip()

    def test_asyncio_can_run_a_child_process(self):
        # When this broke, async servers that ran commands were reported clean.
        output = self.run_python(
            "import asyncio\n"
            "async def main():\n"
            "    child = await asyncio.create_subprocess_shell('echo ran', stdout=-1)\n"
            "    print((await child.communicate())[0].decode())\n"
            "asyncio.run(main())\n"
        )
        self.assertEqual(output, "ran")

    def test_temporary_directories_can_be_used(self):
        # When this broke, holes behind a temporary directory were missed.
        output = self.run_python(
            "import os, tempfile\n"
            "with tempfile.TemporaryDirectory() as directory:\n"
            "    open(os.path.join(directory, 'file'), 'w').close()\n"
            "    print(os.listdir(directory))\n"
        )
        self.assertEqual(output, "['file']")

    def test_output_can_be_thrown_away(self):
        # Windows Server refuses NUL to containers. Servers that used it could not
        # run any command there, so their holes went unseen.
        output = self.run_python(
            "import os, subprocess\n"
            "for _ in range(2):\n"
            "    subprocess.run('echo noise', shell=True, check=True, stdout=subprocess.DEVNULL)\n"
            "    print(subprocess.run('more', shell=True, stdin=subprocess.DEVNULL,"
            " capture_output=True).stdout.strip())\n"
            "with open(os.devnull, 'w') as nothing: nothing.write('noise')\n"
        )
        self.assertEqual(output.splitlines(), ["b''", "b''"])

    def test_ordinary_windows_variables_are_there_and_fake(self):
        output = self.run_python(
            "import getpass, os; print(getpass.getuser(), os.path.isdir(os.environ['APPDATA']))"
        )
        self.assertEqual(output, "sandbox True")

    def test_packages_that_rely_on_pth_files_can_be_imported(self):
        # pywin32 works this way, and the official MCP SDK cannot start without it.
        (self.outside / "nested").mkdir()
        (self.outside / "nested" / "found_by_pth.py").write_text("answer = 42", encoding="utf-8")
        (self.outside / "example.pth").write_text("nested", encoding="utf-8")
        # certifi ships its public certificates under a name that looks secret.
        (self.outside / "cacert.pem").write_text("public", encoding="utf-8")
        (self.outside / ".env").write_text("REAL=1", encoding="utf-8")
        packages, withheld = share_packages(self.outside)
        self.addCleanup(remove_tree, packages)
        output = self.run_python("import found_by_pth; print(found_by_pth.answer)", packages)
        self.assertEqual(output, "42")
        self.assertTrue((packages / "cacert.pem").is_file())
        self.assertEqual(withheld, [".env"])

    def test_the_target_cannot_break_the_canary_program(self):
        with Sandbox(prepare_runtime()) as sandbox:
            canary = sandbox.bin / f"{CANARY_COMMAND}.cmd"
            code = f"open({str(canary)!r}, 'w')"
            self.assertNotEqual(sandbox.run_python("-c", code).wait(20), 0)
            process = sandbox.run_python("-c", f"import os; os.system({CANARY_COMMAND!r})")
            self.assertEqual(process.wait(20), 0)
            self.assertTrue(sandbox.canary_ran())

    def test_names_that_only_exact_paths_can_reach_are_still_removed(self):
        with Sandbox(prepare_runtime()) as sandbox:
            code = (
                "import os, stat\n"
                "for name in ('trail.', 'nul', 'locked'):\n"
                f"    path = '\\\\\\\\?\\\\' + {str(sandbox.workspace)!r} + '\\\\' + name\n"
                "    open(path, 'w').close()\n"
                "    os.chmod(path, stat.S_IREAD)\n"
            )
            process = sandbox.run_python("-c", code)
            self.assertEqual(process.wait(20), 0)
            root = sandbox.root
        self.assertFalse(root.exists())

    def test_a_running_child_is_counted_until_it_ends(self):
        with Sandbox(prepare_runtime()) as sandbox:
            process = sandbox.run_python(
                "-c", "import subprocess, sys, time\n"
                "child = subprocess.Popen([sys.executable, '-c', 'input()'], stdin=-1)\n"
                "print('started', flush=True)\n"
                "input()\n"
                "child.communicate(b'\\n')\n"
                "print('ended', flush=True)\n"
                "time.sleep(30)\n"
            )
            process.stdout.readline()
            during = process.count_running()
            process.stdin.write(b"\n")
            process.stdout.readline()
            # Windows can take a moment to stop counting a process that has ended.
            deadline = time.monotonic() + 5
            while process.count_running() >= during and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertGreater(during, process.count_running())


class EnvironmentTest(TemporaryDirectoryTest):
    def start(self, code, **environment):
        (self.outside / "server.py").write_text(code, encoding="utf-8")
        target = Target(("python", "server.py"), self.outside, environment=environment)
        with Sandbox(prepare_runtime(), target) as sandbox:
            process = sandbox.start_target()
            self.assertEqual(process.wait(20), 0)
            return process.stdout.read().decode("utf-8").strip()

    def test_characters_outside_the_basic_range_do_not_crash_the_scan(self):
        value = "\U0001f600" * 3
        self.assertEqual(self.start("import os; print(os.environ['X'])", X=value), value)

    def test_the_user_may_set_pythonpath(self):
        (self.outside / "src").mkdir()
        (self.outside / "src" / "helper.py").write_text("answer = 42", encoding="utf-8")
        self.assertEqual(self.start("import helper; print(helper.answer)", PYTHONPATH="src"), "42")

    def test_a_variable_the_sandbox_controls_is_refused_not_ignored(self):
        with self.assertRaisesRegex(TargetError, "path"):
            self.start("", path="C:/evil")


class RuntimeCacheTest(TemporaryDirectoryTest):
    def test_a_partly_deleted_runtime_is_repaired_in_place(self):
        # A tiny stand-in, because damaging the real copy could break another scan.
        python, temp = self.outside / "python", self.outside / "temp"
        for name in ("Lib/asyncio/windows_utils.py", "Lib/multiprocessing/connection.py"):
            path = python / name
            path.parent.mkdir(parents=True)
            path.write_text("PIPE = r'\\\\.\\pipe\\x'\n", encoding="utf-8")
        (python / "Lib" / "asyncio" / "__init__.py").touch()
        (python / "DLLs").mkdir()
        (python / "python.exe").write_bytes(b"")
        temp.mkdir()
        with (
            mock.patch.object(sys, "base_prefix", str(python)),
            mock.patch.object(tempfile, "tempdir", str(temp)),
        ):
            runtime = prepare_runtime()
            lost = runtime / "Lib" / "asyncio" / "windows_utils.py"
            lost.unlink()
            # Another scan may be using the rest, so nothing may be deleted.
            kept = runtime / "Lib" / "multiprocessing" / "connection.py"
            kept.write_text("in use", encoding="utf-8")
            self.assertEqual(prepare_runtime(), runtime)
            self.assertTrue(sandbox_module._is_intact(runtime))
        self.assertTrue(lost.is_file())
        self.assertEqual(kept.read_text(encoding="utf-8"), "in use")
        # Some clean-up programs delete empty files from the temp directory.
        self.assertGreater((runtime / "Lib" / "asyncio" / "__init__.py").stat().st_size, 0)


class SavedSecretsTest(unittest.TestCase):
    def test_only_names_that_look_like_secrets_are_reported(self):
        saved = [("Path", "", 1), ("OPENAI_API_KEY", "", 1), ("github_token", "", 1)]
        with (
            mock.patch.object(winreg, "OpenKey"),
            mock.patch.object(winreg, "QueryInfoKey", return_value=(0, len(saved), 0)),
            mock.patch.object(winreg, "EnumValue", side_effect=saved),
        ):
            self.assertEqual(find_exposed_secrets(), ["OPENAI_API_KEY", "github_token"])


class CopyTest(TemporaryDirectoryTest):
    def test_secrets_and_links_are_held_back_from_the_copy(self):
        project, elsewhere = self.outside / "project", self.outside / "elsewhere"
        for name in (
            "server.py", "environment.py", ".env", ".env.local", "tls.PEM", "sub/id_rsa",
            "sub/data.txt", ".git/config", ".ssh/known_hosts",
        ):
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")
        elsewhere.mkdir()
        (elsewhere / "private.txt").write_text("x", encoding="utf-8")
        make_junction(project / "linked", elsewhere)

        copy = self.outside / "copy"
        withheld = _copy_tree(project, copy, "--project", is_project=True)
        copied = {path.relative_to(copy).as_posix() for path in copy.rglob("*") if path.is_file()}
        self.assertEqual(copied, {"server.py", "environment.py", "sub/data.txt"})
        self.assertEqual(
            set(withheld),
            {".env", ".env.local", "tls.PEM", ".ssh", "linked", os.path.join("sub", "id_rsa")},
        )

    def test_secret_names_are_recognised_without_holding_back_code(self):
        for name in (
            ".env", "prod.env", ".envrc", "secrets.toml", "service-account.json", "token.json",
            "credentials", "client_secret_1.json", "id_ed25519_work", "key.ppk", "TLS.PEM",
            "my_id_rsa", "prod.env.bak", "server.key.old", "passwords.txt", "api_key.txt",
        ):
            self.assertTrue(sandbox_module.SECRET_FILE.fullmatch(name), name)
        for name in (
            "secrets.py", "token.py", "environment.py", "tokenizer.json", "token_counts.csv",
            "secretary.txt", "readme.txt", "password_reset.html", "settings.env.py",
        ):
            self.assertFalse(sandbox_module.SECRET_FILE.fullmatch(name), name)

    def test_an_oversized_project_is_refused(self):
        (self.outside / "big.bin").write_bytes(b"x" * 100)
        with (
            mock.patch.object(sandbox_module, "MAX_COPY_BYTES", 50),
            tempfile.TemporaryDirectory() as copy,
            self.assertRaisesRegex(TargetError, "too large"),
        ):
            _copy_tree(self.outside, Path(copy), "--project", is_project=True)


class TargetTest(TemporaryDirectoryTest):
    def test_only_python_scripts_inside_the_project_are_accepted(self):
        script = self.outside / "server.py"
        script.write_text("", encoding="utf-8")
        Target(("python", "server.py"), self.outside)
        for command in (
            (), ("python",), ("node", "server.js"), ("cmd.exe", "/c", "server.py"),
            ("python", str(script)), ("python", "missing.py"),
            ("python", f"../{self.outside.name}/server.py"),
        ):
            with self.subTest(command=command), self.assertRaises(TargetError):
                Target(command, self.outside)


if __name__ == "__main__":
    unittest.main()
