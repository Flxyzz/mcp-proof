import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from mcp_proof.core.agent import Attack
from mcp_proof.core.mapper import ServerMap, describe_tool
from mcp_proof.core.proof import Evidence, Verdict
from mcp_proof.core.report import (
    format_finding, format_report, printable, quote_argument, replay_command,
)
from mcp_proof.core.sandbox import Target
from mcp_proof.core.scanner import Finding, ScanResult

HERE = Path(__file__).resolve().parent
SCRIPT = Path(__file__).name


def example_finding(tool="read_note", verdict=Verdict.PROVEN, agent_id="example", detail="seen"):
    agent = SimpleNamespace(
        id=agent_id, title="Example weakness", reference="MCP05", fix="Fix it.",
        lesson=lambda: f"Lesson about {agent_id}.\n",
    )
    evidence = Evidence(True, verdict is Verdict.PROVEN, False, detail)
    return Finding(agent, Attack(agent_id, tool, "name", "parent"), evidence, verdict)


def example_target(**options):
    return Target(("python", SCRIPT, ":workspace:"), HERE, **options)


class Printable(unittest.TestCase):
    def test_removes_characters_that_could_rewrite_the_terminal(self):
        for hostile in (
            "\x1b[2J", "\x1b]0;title\x07", "\x9b1A", "line\nbreak", "\r", "\t",
            "\u202eevil", "\u2066isolate", "\u200bzero width", "\ud800",
        ):
            with self.subTest(ascii(hostile)):
                self.assertTrue(printable(hostile).isprintable())

    def test_keeps_ordinary_text_in_any_language(self):
        self.assertEqual(printable("lire_note \u00e9\u65e5\u672c"), "lire_note \u00e9\u65e5\u672c")

    def test_shortens_long_text(self):
        self.assertEqual(printable("a" * 50, limit=10), "aaaaaaa...")

    def test_hostile_names_are_neutralised_everywhere_in_the_report(self):
        hostile = "\x1b[2J\u202ename\n"
        server = ServerMap(hostile, hostile, "test", [describe_tool({
            "name": hostile, "inputSchema": {"properties": {hostile: {"type": "string"}}},
        })])
        finding = example_finding(tool=hostile, detail=hostile)
        text = format_report(ScanResult(server, [finding], [hostile]), example_target())
        self.assertTrue(text.replace("\n", "").isprintable())
        # Each copy must have lost its line break too, or it could fake a report line.
        self.assertEqual(text.count("[2J"), text.count("name?"))


class ReplayCommand(unittest.TestCase):
    def test_plain_arguments_are_left_readable(self):
        for argument in ("-m", "--", ":workspace:", "server.py", r"--project=C:\my-server"):
            self.assertEqual(quote_argument(argument), argument)

    @unittest.skipUnless(os.name == "nt", "needs Windows PowerShell")
    def test_powershell_passes_every_argument_through_unchanged(self):
        arguments = [
            r"--project=C:\my.server\a.b", r"--project=C:\my dir\x", "C:\\my dir\\",
            "--tool=it's", "--tool=\u2019;whoami;\u2019", "--tool=$(whoami)`n;&|",
            "--tool=a,b", "@x", "-a.b", "1.0", "--", ":workspace:", "%PATH%",
        ]
        program = "import sys, json; print(json.dumps(sys.argv[1:]))"
        command = " ".join(map(quote_argument, arguments))
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory, "replay.ps1")
            # The byte order mark is what makes 5.1 read the file as UTF-8.
            script.write_text(f"& '{sys.executable}' -c '{program}' {command}", "utf-8-sig")
            result = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                capture_output=True, text=True,
            )
        self.assertEqual(json.loads(result.stdout), arguments)

    def test_a_tool_name_cannot_add_options_to_the_command(self):
        # Once possible: PowerShell 5.1 let the quote end the argument, so the
        # pasted command would have copied C:\ into the hostile server's sandbox.
        finding = example_finding(tool='x" --packages=C:\\ "')
        command = replay_command(finding, example_target())
        self.assertNotIn('"', command)
        self.assertIn("'--tool=x? --packages=C:\\ ?'", command)

    def test_a_tool_name_cannot_run_a_command_in_cmd_either(self):
        # The report is meant for PowerShell, but people paste into what is open.
        with tempfile.TemporaryDirectory() as directory:
            finding = example_finding("read & echo x>pwned.txt & rem ")
            line = replay_command(finding, example_target()).replace("py ", "ver ", 1)
            subprocess.run(["cmd", "/d", "/c", line], cwd=directory, capture_output=True)
            self.assertEqual(os.listdir(directory), [])

    def test_the_reader_is_told_when_a_name_was_changed(self):
        warning = "unsafe to paste"
        self.assertIn(warning, format_finding(example_finding("a & b"), example_target()))
        self.assertNotIn(warning, format_finding(example_finding("$filter"), example_target()))

    def test_repeats_the_python_version_and_the_accepted_risk(self):
        command = replay_command(example_finding(), example_target(allow_saved_variables=True))
        self.assertTrue(command.startswith("py -%d.%d -m mcp_proof" % sys.version_info[:2]))
        self.assertIn(" --allow-saved-variables ", command)

    def test_samples_are_repeated(self):
        target = example_target(samples={("sum", "of"): "1+1"})
        self.assertIn("--sample=sum.of=1+1", replay_command(example_finding(), target))

    def test_environment_values_are_never_printed(self):
        target = example_target(environment={"API_KEY": "do-not-print-me"})
        text = format_finding(example_finding(), target)
        self.assertIn("--env=API_KEY=VALUE", text)
        self.assertNotIn("do-not-print-me", text)

    def test_repeats_the_target_exactly(self):
        command = replay_command(example_finding(), example_target(packages=HERE))
        self.assertIn("--agent=example --tool=read_note --parameter=name --variant=parent", command)
        self.assertIn(quote_argument(f"--project={HERE}"), command)
        self.assertIn(quote_argument(f"--packages={HERE}"), command)
        self.assertTrue(command.endswith(f"-- python {SCRIPT} :workspace:"))


class Report(unittest.TestCase):
    def report(self, findings=(), notes=(), tools=()):
        server = ServerMap("notes", "1.0", "test", list(tools))
        return format_report(ScanResult(server, list(findings), list(notes), working_tools=1), example_target())

    def test_finding_nothing_is_not_called_safe(self):
        text = self.report()
        self.assertIn("The server offers no tools.", text)
        self.assertIn("0 Proven, 0 Likely, 0 Info", text)
        self.assertIn("does not mean the server is safe", text)

    def test_shows_what_was_not_covered(self):
        text = self.report(notes=["list_notes: not tested, it has no text inputs"])
        self.assertIn("Not covered:\n  list_notes: not tested, it has no text inputs", text)

    def test_strongest_findings_come_first(self):
        text = self.report([
            example_finding("third", Verdict.INFO),
            example_finding("second", Verdict.LIKELY),
            example_finding("first", Verdict.PROVEN),
        ])
        positions = [text.index(f"Where:  {name}") for name in ("first", "second", "third")]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("Result: 1 Proven, 1 Likely, 1 Info.", text)

    def test_each_lesson_appears_once(self):
        text = self.report([
            example_finding("a"), example_finding("b"), example_finding("c", agent_id="other"),
        ])
        self.assertEqual(text.count("Lesson about example."), 1)
        self.assertEqual(text.count("Lesson about other."), 1)

    def test_says_so_when_a_finding_was_not_reproduced(self):
        finding = example_finding(verdict=Verdict.LIKELY, detail="")
        self.assertIn("Shown:  not reproduced", format_finding(finding, example_target()))


if __name__ == "__main__":
    unittest.main()
