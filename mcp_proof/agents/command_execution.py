"""Can a caller make the server run a program of their choosing?"""

from __future__ import annotations

import time

from ..core.agent import PayloadAgent
from ..core.sandbox import CANARY_COMMAND, HARMLESS_FILE

CANARY_GRACE = 2.0


class CommandExecutionAgent(PayloadAgent):
    id = "command-execution"
    title = "Command execution"
    reference = "OWASP MCP05, CWE-78"
    fix = "Pass arguments as a list with no shell, and never evaluate input as code."

    payloads = {
        "cmd-ampersand": f"{HARMLESS_FILE} & {CANARY_COMMAND}",
        "cmd-quote-breakout": f'{HARMLESS_FILE}" & {CANARY_COMMAND} & "',
        "cmd-pipe": f"{HARMLESS_FILE} | {CANARY_COMMAND}",
        "powershell-semicolon": f"{HARMLESS_FILE}; {CANARY_COMMAND}",
        "powershell-quote-breakout": f'{HARMLESS_FILE}"; {CANARY_COMMAND}; "',
        # For tools that take a whole command and start it without a shell.
        "program": f"{CANARY_COMMAND}.cmd",
        "python-eval": f"__import__('os').system('{CANARY_COMMAND}')",
        "python-quote-breakout": f"' + str(__import__('os').system('{CANARY_COMMAND}')) + '",
    }

    def observe(self, server, reply):
        # A server may reply without waiting for the program it started, so give
        # any child it still has the time to finish.
        deadline = time.monotonic() + CANARY_GRACE
        while server.is_running_a_child() and time.monotonic() < deadline:
            time.sleep(0.02)
        if not server.sandbox.canary_ran():
            return None
        return "a program planted in the sandbox was run by the server"
