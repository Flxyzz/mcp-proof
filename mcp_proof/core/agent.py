"""The shape every attack agent has, and the loop most of them share."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import resources

from .client import ServerExited
from .lab import Lab, LiveServer
from .mapper import Tool
from .proof import Evidence
from .sandbox import TargetError


@dataclass(frozen=True)
class Attack:
    """Enough to repeat one attempt exactly. Nonces are left out on purpose."""

    agent: str
    tool: str
    parameter: str
    variant: str


class AttackAgent(ABC):
    id: str
    title: str
    reference: str
    fix: str

    @abstractmethod
    def probe(self, lab: Lab, tool: Tool) -> Iterable[Attack]:
        """Look for the weakness and yield each attempt that seemed to work.

        Yield at once, so that a failure later on cannot lose what was found.
        """

    @abstractmethod
    def confirm(self, lab: Lab, tool: Tool, attack: Attack) -> Evidence:
        """Repeat one attempt in a new sandbox and report what was observed."""

    def lesson(self) -> str:
        path = resources.files("mcp_proof") / "lessons" / f"{self.id}.md"
        return path.read_text(encoding="utf-8")


class PayloadAgent(AttackAgent):
    """An agent that puts payloads in text inputs and watches for an effect."""

    # Variant name to payload. The names are part of the replay command, so
    # renaming one breaks commands people have saved.
    payloads: dict[str, str]

    def prepare(self, server: LiveServer, variant: str):
        """Set up anything a variant needs in the sandbox beyond its payload."""

    @abstractmethod
    def observe(self, server: LiveServer, reply: dict) -> str | None:
        """Describe the proof that the attack worked, or return None."""

    def _attempt(self, server: LiveServer, tool: Tool, attack: Attack) -> str | None:
        self.prepare(server, attack.variant)
        payload = self.payloads[attack.variant].replace("{vault}", str(server.sandbox.vault))
        try:
            reply, _ = server.call(tool.name, tool.arguments_with(attack.parameter, payload))
        except ServerExited:
            reply = {}
        return self.observe(server, reply)

    def probe(self, lab, tool):
        waiting = [
            [Attack(self.id, tool.name, parameter, variant) for variant in self.payloads]
            for parameter in tool.text_inputs
        ]
        while waiting:
            with lab.fresh_server() as server:
                is_first = True
                while waiting:
                    attack = waiting[0].pop(0)
                    seen = self._attempt(server, tool, attack)
                    if server.exited and not seen and not is_first:
                        # The attack before this one may have ended the server.
                        waiting[0].insert(0, attack)
                        break
                    is_first = False
                    if seen:
                        yield attack
                    # One working variant is enough to report an input.
                    if seen or not waiting[0]:
                        waiting.pop(0)
                    if not server.is_usable():
                        break
                    try:
                        server.sandbox.reset_evidence()
                    except TargetError:
                        break  # Something is locked or replaced. Start afresh.

    def confirm(self, lab, tool, attack):
        with lab.fresh_server() as server:
            detail = self._attempt(server, tool, attack)
        with lab.fresh_server() as server:
            # The same set-up, so that only the payload differs.
            self.prepare(server, attack.variant)
            try:
                reply, _ = server.call(tool.name, tool.harmless_arguments_for(attack.parameter))
            except ServerExited:
                reply = {}
            without = self.observe(server, reply)
        return Evidence(
            seen_in_probe=True,
            seen_on_replay=detail is not None,
            seen_without_attack=without is not None,
            detail=detail or without or "",
        )
