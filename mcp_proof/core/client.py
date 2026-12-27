"""A small MCP client for servers that are assumed to be hostile.

The official SDK starts the server itself, which would bypass the sandbox, so
this speaks the stdio protocol directly over the sandbox's pipes.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from collections import deque

from .. import __version__

MODERN_VERSION = "2026-07-28"
LEGACY_VERSION = "2025-11-25"
UNSUPPORTED_VERSION = -32022
METHOD_NOT_FOUND = -32601

CLIENT_INFO = {"name": "mcp-proof", "version": __version__}
START_TIMEOUT = 15.0
CALL_TIMEOUT = 10.0
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_TOOL_PAGES = 50
MAX_TOOL_LIST_BYTES = 8 * 1024 * 1024
MAX_NESTING = 100


class ServerError(RuntimeError):
    """The server broke the protocol, or cannot be used."""


class ServerTimeout(ServerError):
    pass


class ServerExited(ServerError):
    pass


class VersionMismatch(ServerError):
    """The server speaks the current protocol, but no version we know."""


class RemoteError(ServerError):
    """A well-formed JSON-RPC error reply."""

    def __init__(self, error):
        error = error if isinstance(error, dict) else {}
        self.code = error.get("code")
        self.data = error.get("data")
        super().__init__(f"{error.get('message', 'unknown error')} ({self.code})")


def _is_nested_too_deeply(message: dict) -> bool:
    # Python reads deeper JSON than it can write back or print, so a reply like
    # that would crash whatever handles it next.
    level = [message]
    for _ in range(MAX_NESTING):
        level = [
            child for parent in level
            for child in (parent.values() if isinstance(parent, dict) else parent)
            if isinstance(child, (dict, list))
        ]
        if not level:
            return False
    return True


class McpSession:
    """One conversation with one running server process."""

    def __init__(self, process):
        self._process = process
        # Bounded, and kept as raw bytes until needed: parsed JSON can take twenty
        # times the space, and the sandbox's memory limit does not cover this side.
        self._lines = queue.Queue(maxsize=16)
        self._outgoing = queue.Queue(maxsize=64)
        self._errors = deque(maxlen=20)
        self._next_id = 0
        self._version = None
        self._closed = False
        self.modern = False
        self.server_info: dict = {}
        # Entries in the tool list that could not be understood.
        self.malformed_tools = 0
        for work in (self._read_lines, self._read_errors, self._write_messages):
            threading.Thread(target=work, daemon=True).start()

    def _read_lines(self):
        try:
            while line := self._process.stdout.readline(MAX_MESSAGE_BYTES + 1):
                if len(line) > MAX_MESSAGE_BYTES:
                    break
                self._deliver(line)
        except (OSError, ValueError):
            pass
        self._deliver(None)

    def _deliver(self, line: bytes | None):
        while not self._closed:
            try:
                return self._lines.put(line, timeout=0.2)
            except queue.Full:
                pass

    def close(self):
        """Let the threads end. A scan opens hundreds of sessions."""
        self._closed = True
        try:
            while True:
                self._outgoing.get_nowait()
        except queue.Empty:
            self._outgoing.put(None)

    def _write_messages(self):
        # On its own thread, because a server that never reads its input would
        # otherwise block this process for ever.
        try:
            while (message := self._outgoing.get()) is not None:
                data = memoryview(message)
                while data:
                    data = data[self._process.stdin.write(data):]
        except (OSError, ValueError):
            pass

    def _read_errors(self):
        try:
            while line := self._process.stderr.readline(4096):
                self._errors.append(line.decode("utf-8", "replace").rstrip())
        except (OSError, ValueError):
            pass

    def has_exited(self) -> bool:
        return self._process.wait(0) is not None

    def count_running(self) -> int:
        return self._process.count_running()

    def recent_errors(self) -> str:
        return "\n".join(self._errors)

    def _send(self, message: dict):
        data = json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"
        try:
            self._outgoing.put_nowait(data)
        except queue.Full:
            raise ServerError("the server does not read its input") from None

    def _next_message(self, deadline: float) -> dict | None:
        """Return the next message, or None once the server has gone."""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise queue.Empty
            line = self._lines.get(timeout=remaining)
            if line is None:
                self._lines.put(None)
                return None
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                continue  # Stray prints on stdout are common and harmless.
            if isinstance(message, dict):
                if _is_nested_too_deeply(message):
                    raise ServerError("the server sent a message nested too deeply")
                return message

    def request(self, method: str, params: dict | None = None, timeout=CALL_TIMEOUT) -> dict:
        params = dict(params or {})
        if self.modern:
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": self._version,
                "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        self._next_id += 1
        request_id = self._next_id
        self._send({"id": request_id, "method": method, "params": params})

        deadline = time.monotonic() + timeout
        while True:
            try:
                message = self._next_message(deadline)
            except queue.Empty:
                raise ServerTimeout(f"no reply to {method} within {timeout:g}s") from None
            if message is None:
                raise ServerExited(f"the server exited during {method}")
            if "method" in message:
                self._decline(message)
            elif message.get("id") == request_id:
                if "error" in message:
                    raise RemoteError(message["error"])
                result = message.get("result")
                if not isinstance(result, dict):
                    raise ServerError(f"malformed reply to {method}")
                return result

    def _decline(self, message: dict):
        # Only legacy servers may ask the client for things. Staying silent
        # would leave such a server waiting and its tool call hanging.
        request_id = message.get("id")
        if self.modern or not isinstance(request_id, (int, str)) or len(str(request_id)) > 100:
            return
        if message["method"] == "ping":
            self._send({"id": request_id, "result": {}})
        else:
            error = {"code": METHOD_NOT_FOUND, "message": "not supported"}
            self._send({"id": request_id, "error": error})

    def open_modern(self):
        """Connect using the 2026-07-28 protocol, which has no handshake."""
        self.modern = True
        self._version = MODERN_VERSION
        try:
            result = self.request("server/discover", timeout=START_TIMEOUT)
            supported = result.get("supportedVersions")
        except RemoteError as error:
            if error.code != UNSUPPORTED_VERSION:
                raise
            result = {}
            supported = error.data.get("supported") if isinstance(error.data, dict) else None
            if not isinstance(supported, list):
                raise VersionMismatch("the server supports no protocol version we know") from error
        if not isinstance(supported, list):
            raise ServerError("the server did not say which versions it supports")
        if MODERN_VERSION not in supported:
            raise VersionMismatch(f"no protocol version in common (server offers {supported})")
        meta = result.get("_meta")
        info = meta.get("io.modelcontextprotocol/serverInfo") if isinstance(meta, dict) else None
        self.server_info = info if isinstance(info, dict) else {}

    def open_legacy(self):
        """Connect using the initialize handshake of 2025-11-25 and earlier."""
        self.modern = False
        result = self.request("initialize", {
            "protocolVersion": LEGACY_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        }, timeout=START_TIMEOUT)
        info = result.get("serverInfo")
        self.server_info = info if isinstance(info, dict) else {}
        self._send({"method": "notifications/initialized"})

    def list_tools(self) -> list[dict]:
        tools, cursor, size = [], None, 0
        for _ in range(MAX_TOOL_PAGES):
            page = self.request("tools/list", {"cursor": cursor} if cursor else {})
            entries = page.get("tools")
            if not isinstance(entries, list):
                raise ServerError("malformed tool list")
            size += len(json.dumps(entries))
            if size > MAX_TOOL_LIST_BYTES:
                raise ServerError("the tool list is too large")
            understood = [
                tool for tool in entries
                if isinstance(tool, dict) and isinstance(tool.get("name"), str)
            ]
            self.malformed_tools += len(entries) - len(understood)
            tools += understood
            cursor = page.get("nextCursor")
            if not cursor:
                return tools
        raise ServerError(f"the tool list did not end after {MAX_TOOL_PAGES} pages")

    def offers(self, method: str, key: str) -> bool:
        """Tell whether a listing other than the tools has anything in it."""
        try:
            return bool(self.request(method).get(key))
        except RemoteError:
            return False

    def call_tool(self, name: str, arguments: dict, timeout=CALL_TIMEOUT) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments}, timeout)
