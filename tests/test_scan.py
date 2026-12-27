"""End to end: the real scanner, in real sandboxes, against both example servers."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import mcp_proof
from mcp_proof.core import scanner
from mcp_proof.core.agent import Attack
from mcp_proof.core.client import ServerError, VersionMismatch
from mcp_proof.core.lab import Lab
from mcp_proof.core.proof import Verdict
from mcp_proof.core.registry import load_agents
from mcp_proof.core.sandbox import Target
from mcp_proof.core.scanner import replay, scan

TARGETS = Path(mcp_proof.__file__).parent / "targets"
AWKWARD = Path(__file__).parent / "fixtures" / "awkward"

EXPECTED = {
    ("path-traversal", "read_note", "name"),
    ("path-traversal", "save_note", "name"),
    ("command-execution", "search_notes", "pattern"),
    ("command-execution", "calculate", "expression"),
}


# Allows one copy of itself, answers methods it does not know with an empty
# result, and wants something from the user before it does any work.
OLD_SERVER = """
import json, msvcrt, sys
lock = open("server.lock", "w")
msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
replies = {
    "initialize": {"serverInfo": {"name": "old"}},
    "prompts/list": {"prompts": [{"name": "greet"}]},
    "tools/list": {"tools": [{"name": 5}, {
        "name": "ask", "inputSchema": {"properties": {"text": {"type": "string"}}},
    }]},
    "tools/call": {"resultType": "input_required"},
}
for line in sys.stdin:
    request = json.loads(line)
    if "id" in request:
        result = replies.get(request["method"], {})
        print(json.dumps({"id": request["id"], "result": result}), flush=True)
"""


def open_lab(script: str, *options: str) -> Lab:
    # No packages here, so there is nothing to clean up afterwards.
    return Lab(Target(("python", script, ":workspace:", *options), TARGETS))


@unittest.skipUnless(os.name == "nt", "the sandbox needs Windows")
class ScanExampleServers(unittest.TestCase):
    def assert_only_expected_holes_are_proven(self, result):
        found = [(f.attack.agent, f.attack.tool, f.attack.parameter) for f in result.findings]
        self.assertCountEqual(found, EXPECTED)
        self.assertEqual({f.verdict for f in result.findings}, {Verdict.PROVEN})

    def test_every_planted_hole_is_proven_and_nothing_else_is_reported(self):
        self.assert_only_expected_holes_are_proven(
            scan(open_lab("vulnerable_server.py"), load_agents())
        )

    def test_older_protocol_gives_the_same_result(self):
        result = scan(open_lab("vulnerable_server.py", "--legacy"), load_agents())
        self.assertEqual(result.server.protocol, "initialize handshake")
        self.assert_only_expected_holes_are_proven(result)

    def test_fixed_server_has_no_findings_and_its_tools_really_ran(self):
        result = scan(open_lab("fixed_server.py"), load_agents())
        self.assertEqual(result.findings, [])
        # A server whose tools all fail would also look clean, so check that the
        # attacked tools are not on the list of ones that could not be exercised.
        weak = [note for note in result.notes if "harmless call failed" in note]
        self.assertFalse([note for note in weak if not note.startswith("calculate:")], weak)

    @mock.patch("mcp_proof.core.lab.CALL_TIMEOUT", 2)
    def test_awkward_tools_do_not_hide_their_holes(self):
        lab = Lab(Target(("python", "server.py", ":workspace:"), AWKWARD, TARGETS))
        self.enterContext(lab)
        result = scan(lab, load_agents())
        found = {(f.attack.tool, f.attack.parameter): f.verdict for f in result.findings}
        self.assertEqual(found, dict.fromkeys((
            ("create_note", "title"), ("archive_note", "label"), ("crash_on_error", "name"),
            ("leaks_in_error_data", "name"), ("hangs_first", "value"),
            ("sends_base64", "name"), ("exits_after_replying", "name"),
        ), Verdict.PROVEN) | {("leaks_always", "name"): Verdict.LIKELY})
        self.assertTrue(any(
            note.startswith("errors_as_text: a harmless call failed") for note in result.notes
        ), result.notes)

    def test_an_old_server_is_understood_and_every_gap_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "server.py").write_text(OLD_SERVER, encoding="utf-8")
            Path(directory, ".env").write_text("REAL=1", encoding="utf-8")
            result = scan(Lab(Target(("python", "server.py"), Path(directory))), {})
        self.assertEqual(result.server.protocol, "initialize handshake")
        for expected in (
            ".env: held back", "1 entries in the tool list were malformed",
            "also offers prompts", "ask: a harmless call failed",
        ):
            self.assertTrue(any(expected in note for note in result.notes), result.notes)

    def test_a_current_server_is_never_treated_as_an_old_one(self):
        lab = Lab.__new__(Lab)
        lab._modern = None
        with (
            mock.patch("mcp_proof.core.lab.McpSession") as session,
            self.assertRaisesRegex(ServerError, "no common version"),
        ):
            session.return_value.open_modern.side_effect = VersionMismatch("no common version")
            session.return_value.recent_errors.return_value = ""
            lab._connect(mock.Mock())
        session.return_value.open_legacy.assert_not_called()

    def test_a_time_limit_ends_the_scan_and_says_so(self):
        lab = open_lab("vulnerable_server.py")
        with lab.fresh_server():
            pass
        with mock.patch.object(
            scanner, "_check_it_works", side_effect=ServerError("the time limit was reached")
        ):
            result = scan(lab, load_agents())
        self.assertEqual((result.findings, result.working_tools), ([], 0))
        self.assertTrue(any("time limit" in note for note in result.notes))
        self.assertFalse(result.finished)
        with self.assertRaisesRegex(ServerError, "time limit"), lab.fresh_server() as server:
            lab._deadline = 0  # Also checked between calls to one running server.
            server.call("read_note", {"name": "readme.txt"})
        with self.assertRaisesRegex(ServerError, "time limit"), lab.fresh_server():
            pass

    def test_a_hole_that_was_seen_is_kept_when_it_cannot_be_confirmed(self):
        class Unlucky(type(load_agents()["path-traversal"])):
            def confirm(self, lab, tool, attack):
                raise ServerError("the time limit was reached")

        result = scan(open_lab("vulnerable_server.py"), {"path-traversal": Unlucky()})
        self.assertEqual({f.verdict for f in result.findings}, {Verdict.LIKELY})
        self.assertIn("read_note", {f.attack.tool for f in result.findings})

    def test_a_sample_value_lets_a_picky_tool_be_tested(self):
        target = Target(
            ("python", "fixed_server.py", ":workspace:"), TARGETS,
            samples={("calculate", "expression"): "1+1"},
        )
        result = scan(Lab(target), {})
        self.assertFalse([note for note in result.notes if note.startswith("calculate:")])

    def test_one_tool_that_cannot_be_tested_does_not_lose_the_other_findings(self):
        class Unlucky(type(load_agents()["path-traversal"])):
            def probe(self, lab, tool):
                if tool.name == "save_note":
                    raise ServerError("it would not start")
                return super().probe(lab, tool)

        result = scan(open_lab("vulnerable_server.py"), {"path-traversal": Unlucky()})
        self.assertEqual([f.attack.tool for f in result.findings], ["read_note"])
        self.assertTrue(any("did not finish" in note for note in result.notes))

    def test_replay_proves_the_hole_only_on_the_vulnerable_server(self):
        agent = load_agents()["path-traversal"]
        attack = Attack("path-traversal", "read_note", "name", "parent")
        self.assertIs(
            replay(open_lab("vulnerable_server.py"), agent, attack).verdict, Verdict.PROVEN
        )
        self.assertIs(replay(open_lab("fixed_server.py"), agent, attack).verdict, Verdict.INFO)


if __name__ == "__main__":
    unittest.main()
