"""The client must survive servers that are broken, old, slow or hostile."""

import json
import os
import threading
import time
import unittest
from unittest import mock

from mcp_proof.core import client
from mcp_proof.core.client import (
    McpSession, RemoteError, ServerError, ServerExited, ServerTimeout,
    VersionMismatch,
    VersionMismatch,
)


class FakeProcess:
    """Real pipes, so buffering and end-of-file behave as they do for a server."""

    def __init__(self, respond):
        server_in, client_out = os.pipe()
        client_in, server_out = os.pipe()
        client_err, server_err = os.pipe()
        self.stdin = os.fdopen(client_out, "wb", buffering=0)
        self.stdout = os.fdopen(client_in, "rb")
        self.stderr = os.fdopen(client_err, "rb")
        self.received = []
        self._respond = respond
        self._input = os.fdopen(server_in, "rb")
        self._output = os.fdopen(server_out, "wb", buffering=0)
        self._errors = os.fdopen(server_err, "wb", buffering=0)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        with self._input, self._output, self._errors:
            try:
                for line in self._input:
                    message = json.loads(line)
                    self.received.append(message)
                    for reply in self._respond(message) or ():
                        if reply is None:
                            return
                        if not isinstance(reply, bytes):
                            reply = json.dumps(reply).encode() + b"\n"
                        self._output.write(reply)
            except OSError:
                pass

    def wait(self, timeout):
        self._thread.join(timeout)
        return None if self._thread.is_alive() else 0

    def close(self):
        self.stdin.close()
        self._thread.join(5)
        self.stdout.close()
        self.stderr.close()


def result(message, value):
    return {"jsonrpc": "2.0", "id": message["id"], "result": value}


def failure(message, code, data=None):
    return {"jsonrpc": "2.0", "id": message["id"],
            "error": {"code": code, "message": "no", "data": data}}


class ClientTest(unittest.TestCase):
    def connect(self, respond):
        self.process = FakeProcess(respond)
        self.addCleanup(self.process.close)
        return McpSession(self.process)

    def test_modern_server_is_discovered_and_every_request_carries_its_version(self):
        def respond(message):
            if message["method"] == "server/discover":
                return [result(message, {
                    "supportedVersions": ["2026-07-28"],
                    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "demo"}},
                })]
            return [result(message, {"tools": [{"name": "read"}]})]

        session = self.connect(respond)
        session.open_modern()
        self.assertEqual(session.list_tools(), [{"name": "read"}])
        self.assertTrue(session.modern)
        self.assertEqual(session.server_info, {"name": "demo"})
        self.assertEqual(
            [message["method"] for message in self.process.received],
            ["server/discover", "tools/list"],
        )
        for message in self.process.received:
            meta = message["params"]["_meta"]
            self.assertEqual(meta["io.modelcontextprotocol/protocolVersion"], "2026-07-28")

    def test_modern_server_without_a_common_version_is_a_plain_server_error(self):
        session = self.connect(
            lambda message: [failure(message, -32022, {"supported": ["2030-01-01"]})]
        )
        with self.assertRaisesRegex(ServerError, "2030-01-01") as caught:
            session.open_modern()
        # The caller falls back to the old handshake on anything else, which the
        # specification forbids once a server has identified itself as modern.
        self.assertIsInstance(caught.exception, VersionMismatch)

    def test_an_older_server_that_answers_everything_is_not_a_version_mismatch(self):
        session = self.connect(lambda message: [result(message, {})])
        with self.assertRaises(ServerError) as caught:
            session.open_modern()
        self.assertNotIsInstance(caught.exception, VersionMismatch)

    def test_unsupported_version_reply_with_malformed_data_does_not_crash(self):
        session = self.connect(lambda message: [failure(message, -32022, "nonsense")])
        with self.assertRaises(ServerError):
            session.open_modern()

    def test_unknown_discover_method_is_reported_so_the_caller_can_fall_back(self):
        session = self.connect(lambda message: [failure(message, -32601)])
        with self.assertRaises(RemoteError):
            session.open_modern()

    def test_legacy_handshake_is_completed_without_modern_metadata(self):
        done = threading.Event()

        def respond(message):
            if message["method"] == "initialize":
                return [result(message, {"serverInfo": {"name": "old"}})]
            done.set()

        session = self.connect(respond)
        session.open_legacy()
        self.assertTrue(done.wait(5))
        self.assertEqual(session.server_info, {"name": "old"})
        opening, initialized = self.process.received
        self.assertNotIn("_meta", opening["params"])
        self.assertEqual(initialized["method"], "notifications/initialized")
        self.assertNotIn("id", initialized)

    def test_stray_output_on_stdout_is_ignored(self):
        session = self.connect(lambda message: [
            b"Starting up...\n", b"\xff\xfe\n", b"[1, 2]\n", b"[" * 200_000 + b"\n",
            result(message, {"ok": True}),
        ])
        self.assertEqual(session.request("anything"), {"ok": True})

    def test_requests_from_a_legacy_server_are_answered_so_it_does_not_hang(self):
        def respond(message):
            if message.get("method") == "tools/call":
                self.pending = message
                return [
                    {"jsonrpc": "2.0", "id": "p", "method": "ping"},
                    {"jsonrpc": "2.0", "id": "r", "method": "roots/list"},
                ]
            if message.get("id") == "r":
                return [result(self.pending, {"content": []})]

        session = self.connect(respond)
        self.assertEqual(session.call_tool("read", {}), {"content": []})
        replies = {message["id"]: message for message in self.process.received[1:]}
        self.assertEqual(replies["p"]["result"], {})
        self.assertEqual(replies["r"]["error"]["code"], -32601)

    def test_a_modern_server_never_receives_a_reply(self):
        session = self.connect(lambda message: [
            {"jsonrpc": "2.0", "id": "p", "method": "ping"}, result(message, {}),
        ])
        session.modern = True
        session.request("first")
        session.request("second")
        self.assertEqual(
            [message.get("method") for message in self.process.received], ["first", "second"]
        )

    def test_replies_to_other_requests_are_ignored(self):
        session = self.connect(lambda message: [
            {"jsonrpc": "2.0", "id": 999, "result": {"wrong": 1}},
            {"jsonrpc": "2.0", "id": str(message["id"]), "result": {"wrong": 2}},
            result(message, {"right": True}),
        ])
        self.assertEqual(session.request("anything"), {"right": True})

    def test_a_late_reply_is_not_mistaken_for_the_next_one(self):
        late = []

        def respond(message):
            if message["method"] == "slow":
                late.append(message)
                return []
            return [result(late[0], {"from": "slow"}), result(message, {"from": "fast"})]

        session = self.connect(respond)
        with self.assertRaises(ServerTimeout):
            session.request("slow", timeout=0.1)
        self.assertEqual(session.request("fast"), {"from": "fast"})

    def test_chatter_does_not_postpone_the_timeout(self):
        stop = threading.Event()
        self.addCleanup(stop.set)

        def respond(message):
            while not stop.wait(0.01):
                yield {"jsonrpc": "2.0", "method": "notifications/message"}

        session = self.connect(respond)
        with self.assertRaises(ServerTimeout):
            session.request("anything", timeout=0.3)
        stop.set()

    def test_a_server_that_never_reads_cannot_block_the_scan(self):
        # Fills the pipe: the server asks for a reply and then ignores its input.
        unread, ours = os.pipe()
        session = self.connect(lambda message: [])
        # Must come first in the clean-up, or closing our end waits for the write.
        self.addCleanup(os.close, unread)
        self.addCleanup(self.process.stdin.close)
        self.process.stdin = os.fdopen(ours, "wb", buffering=0)
        with self.assertRaises(ServerTimeout):
            session.request("tools/list", {"filler": "x" * 1_000_000}, timeout=0.3)

    def test_deeply_nested_replies_are_refused(self):
        # Python could read them but crashed when handling them.
        nested = json.loads("[" * 500 + "]" * 500)
        session = self.connect(lambda message: [result(message, {"content": nested})])
        with self.assertRaisesRegex(ServerError, "nested"):
            session.request("tools/list")

    def test_closing_ends_the_threads_even_with_unread_output(self):
        before = threading.active_count()
        session = self.connect(
            lambda message: [result(message, {})] + [{"noise": number} for number in range(50)]
        )
        session.request("tools/list")
        session.close()
        self.process.close()
        deadline = time.monotonic() + 5
        while threading.active_count() > before and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertLessEqual(threading.active_count(), before)

    def test_an_exit_is_reported_and_stays_reported(self):
        session = self.connect(lambda message: [None])
        for _ in range(2):
            with self.assertRaises(ServerExited):
                session.request("anything", timeout=5)
        self.assertTrue(session.has_exited())

    def test_an_oversized_message_ends_the_session(self):
        with mock.patch.object(client, "MAX_MESSAGE_BYTES", 1000):
            session = self.connect(lambda message: [result(message, {"x": "y" * 2000})])
            with self.assertRaises(ServerExited):
                session.request("anything", timeout=5)

    def test_malformed_replies_raise_instead_of_crashing(self):
        for reply in ({"result": "text"}, {"error": "text"}, {}):
            with self.subTest(reply=reply):
                session = self.connect(lambda message: [{"id": message["id"], **reply}])
                with self.assertRaises(ServerError):
                    session.request("anything", timeout=5)

    def test_tool_listing_follows_pages_and_drops_malformed_entries(self):
        def respond(message):
            if message["params"].get("cursor") == "2":
                return [result(message, {"tools": [{"name": "b"}]})]
            return [result(message, {
                "tools": [{"name": "a"}, "junk", {"name": 5}], "nextCursor": "2",
            })]

        self.assertEqual(
            self.connect(respond).list_tools(), [{"name": "a"}, {"name": "b"}]
        )

    def test_endless_tool_pages_are_cut_off(self):
        session = self.connect(
            lambda message: [result(message, {"tools": [], "nextCursor": "again"})]
        )
        with self.assertRaisesRegex(ServerError, "did not end"):
            session.list_tools()
        self.assertEqual(len(self.process.received), client.MAX_TOOL_PAGES)


if __name__ == "__main__":
    unittest.main()
