"""Hand out running servers. This is the only way agents can reach a target."""

from __future__ import annotations

import time
from contextlib import contextmanager

from .client import (
    CALL_TIMEOUT, McpSession, RemoteError, ServerError, ServerExited, VersionMismatch,
)
from .sandbox import (
    Sandbox, Target, prepare_runtime, remove_tree, share_packages, verify_isolation,
)


class LiveServer:
    """A target running in its own sandbox."""

    def __init__(self, sandbox: Sandbox, session: McpSession, check_time=lambda: None):
        self.sandbox = sandbox
        self.session = session
        self._processes_at_start = session.count_running()
        self._broken = False
        self.exited = False
        self._check_time = check_time

    def call(self, tool_name: str, arguments: dict) -> tuple[dict, bool]:
        """Call a tool and return its reply, and whether the call succeeded.

        Failures are data here: an attack often lands and then makes the server
        return an error or hang, so the caller still has to look for evidence.
        """
        self._check_time()
        try:
            reply = self.session.call_tool(tool_name, arguments, CALL_TIMEOUT)
        except ServerExited:
            self._broken = self.exited = True
            raise
        except ServerError as error:
            # Only a proper error reply shows that the server is still listening.
            self._broken = not isinstance(error, RemoteError)
            # The data goes along, because a secret can leak through it too.
            return {"error": str(error), "data": getattr(error, "data", None)}, False
        # Any other type means the tool has not run yet and wants something first.
        finished = reply.get("resultType", "complete") == "complete"
        return reply, finished and not reply.get("isError")

    def is_usable(self) -> bool:
        """Tell whether another call would get a fair hearing.

        A crash closes the pipes before Windows reports the process as gone, and
        a hung server never does, so the calls themselves are the better witness.
        """
        return not self._broken and not self.session.has_exited()

    def is_running_a_child(self) -> bool:
        expected = self._processes_at_start - self.session.has_exited()
        return self.session.count_running() > expected


class Lab:
    """Use as a context manager, so the shared copy of the packages is removed."""

    def __init__(self, target: Target, time_limit: float = 3600):
        self.target = target
        self._time_limit = time_limit
        self.runtime = prepare_runtime()
        # Checked here so that no code path can run a target without it.
        verify_isolation(self.runtime)
        self._modern: bool | None = None
        self._packages, self.withheld_packages = (
            share_packages(target.packages) if target.packages else (None, [])
        )
        self._deadline = time.monotonic() + time_limit

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self._packages:
            remove_tree(self._packages)

    def check_time(self):
        # A server that stalls on every call, or lists thousands of tools, could
        # otherwise keep a scan going for days.
        if time.monotonic() > self._deadline:
            raise ServerError(f"the time limit of {self._time_limit / 60:g} minutes was reached")

    @contextmanager
    def fresh_server(self):
        """Yield the target in a new sandbox, destroyed on exit."""
        self.check_time()
        with Sandbox(self.runtime, self.target, self._packages) as sandbox:
            session = self._connect(sandbox)
            try:
                yield LiveServer(sandbox, session, self.check_time)
            finally:
                session.close()

    def _connect(self, sandbox: Sandbox) -> McpSession:
        if self._modern is not False:
            process = sandbox.start_target()
            session = McpSession(process)
            try:
                session.open_modern()
                self._modern = True
                return session
            except ServerError as error:
                # Anything but a version mismatch means an older server, per the
                # 2026-07-28 rules on backward compatibility. Once known to be
                # modern, it is a fault.
                session.close()
                if self._modern or isinstance(error, VersionMismatch):
                    raise self._explain(session, error) from error
            # An older server may have given up after a request it did not
            # understand. Closed first, in case it allows only one of itself.
            process.close()
        session = McpSession(sandbox.start_target())
        try:
            session.open_legacy()
        except ServerError as error:
            session.close()
            raise self._explain(session, error) from error
        self._modern = False
        return session

    @staticmethod
    def _explain(session: McpSession, error: ServerError) -> ServerError:
        output = session.recent_errors()
        return ServerError(
            f"could not start the server: {error}"
            + (f"\nIts last output was:\n{output}" if output else "")
        )
