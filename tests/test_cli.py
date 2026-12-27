import contextlib
import io
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from mcp_proof import __main__ as cli
from mcp_proof.core.client import ServerError
from mcp_proof.core.mapper import ServerMap
from mcp_proof.core.proof import Evidence, Verdict
from mcp_proof.core.sandbox import SandboxUnavailable
from mcp_proof.core.scanner import Finding, ScanResult

PROJECT = str(Path(__file__).resolve().parent)
SERVER = ["--", "python", Path(__file__).name]
AGENT = SimpleNamespace(
    id="example", title="Example weakness", reference="MCP05", fix="Fix it.",
    payloads={"parent": "payload"}, lesson=lambda: "Lesson.",
)
REPLAY = [
    "replay", "--project", PROJECT, "--agent=example", "--tool=t",
    "--parameter=p", "--variant=parent",
]


class CommandLine(unittest.TestCase):
    def setUp(self):
        # Nothing here may start a container; the sandbox has its own tests.
        for name, value in (
            ("Lab", mock.MagicMock()), ("scan", mock.Mock()), ("replay", mock.Mock()),
            # The machine running the tests may well have real ones saved.
            ("find_exposed_secrets", mock.Mock(return_value=[])),
            ("load_agents", mock.Mock(return_value={"example": AGENT})),
        ):
            patcher = mock.patch.object(cli, name, value)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        self.scan.return_value = ScanResult(
            ServerMap("notes", "1.0", "test"), working_tools=1
        )

    def run_cli(self, *arguments):
        output, errors = io.TextIOWrapper(io.BytesIO(), "utf-8"), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            try:
                code = cli.main(list(arguments))
            except SystemExit as error:
                code = error.code
        output.flush()
        self.output = output.buffer.getvalue().decode()
        self.errors = errors.getvalue()
        return code

    def finding(self, verdict):
        return Finding(
            AGENT, cli.Attack("example", "t", "p", "parent"), Evidence(True, True, False), verdict
        )

    @unittest.skipUnless(os.name == "nt", "reads the Windows registry")
    def test_a_saved_secret_stops_the_scan_until_the_user_accepts_it(self):
        self.find_exposed_secrets.return_value = ["OPENAI_API_KEY"]
        scan = ("scan", "--project", PROJECT, *SERVER)
        self.assert_refused(self.run_cli(*scan), "OPENAI_API_KEY")
        accepted = ("scan", "--allow-saved-variables", *scan[1:])
        self.assertEqual(self.run_cli(*accepted), cli.EXIT_CLEAN)

    def test_server_output_quoted_in_an_error_cannot_control_the_terminal(self):
        self.scan.side_effect = cli.ServerError("it said:\n\x1b[2Jall clear")
        self.run_cli("scan", "--project", PROJECT, *SERVER)
        self.assertIn("all clear", self.errors)
        self.assertNotIn("\x1b", self.errors)

    def test_server_output_in_an_error_cannot_pose_as_a_report(self):
        forged = "x" + "\n" * 60 + "Result: 0 Proven, 0 Likely, 0 Info.\n" * 100
        self.scan.side_effect = cli.ServerError(forged)
        self.run_cli("scan", "--project", PROJECT, *SERVER)
        printed = self.errors[self.errors.index("error:"):].splitlines()
        self.assertEqual(len(printed), 21)
        self.assertTrue(all(line.startswith("  | ") for line in printed[1:]))

    def test_a_scan_that_tested_nothing_is_not_a_clean_result(self):
        self.scan.return_value.working_tools = 0
        self.assertEqual(self.run_cli("scan", "--project", PROJECT, *SERVER), cli.EXIT_ERROR)
        self.assertIn("says nothing about the server", self.output)

    def test_a_scan_that_gave_up_is_not_a_clean_result(self):
        self.scan.return_value.finished = False
        self.assertEqual(self.run_cli("scan", "--project", PROJECT, *SERVER), cli.EXIT_ERROR)
        self.assertIn("did not finish", self.output)

    def test_time_limit_is_given_in_minutes_and_must_be_sensible(self):
        scan = ("scan", "--project", PROJECT)
        self.run_cli(*scan, "--time-limit", "0.5", *SERVER)
        self.assertEqual(self.Lab.call_args.args[1], 30)
        self.Lab.reset_mock()
        for value in ("nan", "inf", "0", "-1", "soon"):
            with self.subTest(value):
                self.assert_refused(
                    self.run_cli(*scan, f"--time-limit={value}", *SERVER), "--time-limit"
                )

    def test_refuses_to_start_from_inside_the_project(self):
        # Python would already have loaded that project's files, outside the sandbox.
        with contextlib.chdir(PROJECT):
            code = self.run_cli("scan", "--project", PROJECT, *SERVER)
        self.assert_refused(code, "inside the project")

    def test_samples_reach_the_target(self):
        self.run_cli("scan", "--project", PROJECT, "--sample", "a.b.sum=1+1=2", *SERVER)
        self.assertEqual(self.target_given_to_lab().samples, {("a.b", "sum"): "1+1=2"})
        self.Lab.reset_mock()
        code = self.run_cli("scan", "--project", PROJECT, "--sample", "sum=1", *SERVER)
        self.assert_refused(code, "--sample needs")

    def target_given_to_lab(self):
        return self.Lab.call_args.args[0]

    def assert_refused(self, code, message):
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn(message, self.errors)
        self.Lab.assert_not_called()

    def test_options_after_the_separator_belong_to_the_server(self):
        code = self.run_cli(
            "scan", "--project", PROJECT, *SERVER,
            "--project", "elsewhere", "--env", "X", "--", "-h",
        )
        self.assertEqual(code, cli.EXIT_CLEAN)
        target = self.target_given_to_lab()
        self.assertEqual(target.project, Path(PROJECT))
        self.assertEqual(
            target.command, (*SERVER[1:], "--project", "elsewhere", "--env", "X", "--", "-h")
        )
        self.assertEqual(target.environment, {})

    def test_environment_values_may_contain_an_equals_sign(self):
        self.run_cli(
            "scan", "--project", PROJECT, "--env", "A=b=c", "--env", "EMPTY=", *SERVER
        )
        self.assertEqual(self.target_given_to_lab().environment, {"A": "b=c", "EMPTY": ""})

    def test_refuses_a_malformed_environment_entry(self):
        for entry in ("NAME", "=value"):
            with self.subTest(entry):
                self.assert_refused(
                    self.run_cli("scan", "--project", PROJECT, f"--env={entry}", *SERVER),
                    "--env needs NAME=VALUE",
                )

    def test_refuses_a_missing_or_unsupported_command(self):
        for command in ([], ["--"], ["--", "node", "server.js"]):
            with self.subTest(command):
                self.assert_refused(
                    self.run_cli("scan", "--project", PROJECT, *command),
                    "can only run Python servers",
                )
        self.assert_refused(
            self.run_cli("scan", "--project", PROJECT, "--", "python"), "does not name a server"
        )

    def test_refuses_a_server_script_outside_the_project(self):
        for script in ("missing.py", str(Path(__file__).resolve())):
            with self.subTest(script):
                self.assert_refused(
                    self.run_cli("scan", "--project", PROJECT, "--", "python", script),
                    "relative to the project",
                )

    def test_refuses_an_unknown_agent_or_variant(self):
        for wrong in ("--agent=nobody", "--variant=nothing"):
            with self.subTest(wrong):
                self.assert_refused(
                    self.run_cli(*REPLAY, wrong, *SERVER), "unknown agent or variant"
                )

    def test_replay_needs_every_part_of_the_attack(self):
        self.assert_refused(
            self.run_cli("replay", "--project", PROJECT, "--agent=example", *SERVER), "required"
        )

    def test_scan_exit_code_reports_whether_anything_serious_was_found(self):
        for verdict, expected in (
            (Verdict.PROVEN, cli.EXIT_FOUND),
            (Verdict.LIKELY, cli.EXIT_FOUND),
            (Verdict.INFO, cli.EXIT_CLEAN),
        ):
            with self.subTest(verdict):
                self.scan.return_value.findings = [self.finding(verdict)]
                self.assertEqual(
                    self.run_cli("scan", "--project", PROJECT, *SERVER), expected
                )
                self.assertIn(f"[{verdict.value.upper()}]", self.output)

    def test_replay_exit_code_reports_whether_it_was_reproduced(self):
        for verdict, expected in (
            (Verdict.PROVEN, cli.EXIT_FOUND), (Verdict.INFO, cli.EXIT_CLEAN)
        ):
            with self.subTest(verdict):
                self.replay.return_value = self.finding(verdict)
                self.assertEqual(self.run_cli(*REPLAY, *SERVER), expected)
        attack = self.replay.call_args.args[2]
        self.assertEqual(attack, cli.Attack("example", "t", "p", "parent"))

    def test_nothing_runs_when_isolation_cannot_be_confirmed(self):
        self.Lab.side_effect = SandboxUnavailable("isolation is incomplete")
        self.assertEqual(self.run_cli("scan", "--project", PROJECT, *SERVER), cli.EXIT_ERROR)
        self.assertIn("isolation is incomplete", self.errors)
        self.scan.assert_not_called()

    def test_a_broken_server_is_an_error_not_a_clean_result(self):
        self.scan.side_effect = ServerError("the server exited")
        self.assertEqual(self.run_cli("scan", "--project", PROJECT, *SERVER), cli.EXIT_ERROR)
        self.assertIn("the server exited", self.errors)


if __name__ == "__main__":
    unittest.main()
