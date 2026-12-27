"""Run every agent against every tool and collect what was found."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .agent import Attack, AttackAgent
from .client import ServerError, ServerExited, ServerTimeout
from .lab import Lab
from .mapper import ServerMap, Tool, enumerate_tools
from .proof import Evidence, Verdict, classify_evidence
from .sandbox import TargetError

# Many tools report a failure as ordinary text and never set isError.
FAILURE_TEXT = re.compile(
    r"\W*(\w*error|\w*exception|traceback|failed|invalid|unsupported)\b"
    r"|.*(no such file|not found|cannot |could not|unable to|does not exist|denied"
    r"|success\W+false)",
    re.IGNORECASE,
)
CANNOT_CONTINUE = (ServerError, TargetError, OSError)
OTHER_FEATURES = {
    "resources": ("resources/list", "resources"),
    "resource templates": ("resources/templates/list", "resourceTemplates"),
    "prompts": ("prompts/list", "prompts"),
}


@dataclass(frozen=True)
class Finding:
    agent: AttackAgent
    attack: Attack
    evidence: Evidence
    verdict: Verdict


@dataclass
class ScanResult:
    server: ServerMap
    findings: list[Finding] = field(default_factory=list)
    # What the scan did not cover. Silence about gaps would read as safety.
    notes: list[str] = field(default_factory=list)
    # Tools that did their job when called normally. With none, finding nothing
    # means nothing.
    working_tools: int = 0
    finished: bool = True


def _describe_failure(reply: dict) -> str:
    if "error" in reply:
        return str(reply["error"])
    if reply.get("resultType", "complete") != "complete":
        return "the tool asked for more input first"
    content = reply.get("content")
    for part in content if isinstance(content, list) else []:
        if isinstance(part, dict) and isinstance(part.get("text"), str):
            return part["text"][:120]
    return "no reason given"


def _check_it_works(lab: Lab, tool: Tool, result: ScanResult):
    """Call a tool normally first. One that always fails would look clean."""
    # A server each, or a file left by one tool could make the next look fine.
    with lab.fresh_server() as server:
        try:
            reply, succeeded = server.call(tool.name, tool.harmless_arguments())
        except ServerExited:
            reply, succeeded = {"error": "the server exited"}, False
    reason = _describe_failure(reply)
    if succeeded and not FAILURE_TEXT.match(reason):
        result.working_tools += 1
    else:
        result.notes.append(
            f"{tool.name}: a harmless call failed, so finding nothing means little. "
            f"Give it a realistic value with --sample ({reason})"
        )


def _note_other_features(session) -> list[str]:
    notes = []
    try:
        for name, (method, key) in OTHER_FEATURES.items():
            if session.offers(method, key):
                notes.append(f"the server also offers {name}, which are not tested yet")
    except (ServerExited, ServerTimeout):
        notes.append("resources and prompts: the server stopped answering when asked for them")
    except ServerError:
        pass
    return notes


def scan(lab: Lab, agents: dict[str, AttackAgent], progress=lambda message: None) -> ScanResult:
    with lab.fresh_server() as server:
        result = ScanResult(enumerate_tools(server.session, lab.target.samples))
        result.notes += [
            f"{name}: held back from the sandbox, it is a link or may hold a real secret"
            for name in server.sandbox.withheld + lab.withheld_packages
        ]
        if server.session.malformed_tools:
            result.notes.append(
                f"{server.session.malformed_tools} entries in the tool list were malformed"
            )
        result.notes += _note_other_features(server.session)
    for tool in result.server.tools:
        result.notes += [
            f"{tool.name}: input {name} was not tested, it is not plain text"
            for name in tool.untested_inputs
        ]
        if not tool.text_inputs:
            if not tool.untested_inputs:
                result.notes.append(f"{tool.name}: not tested, it has no text inputs")
            continue
        # One bad tool must not cost the findings made so far.
        try:
            _check_it_works(lab, tool, result)
        except CANNOT_CONTINUE as error:
            result.notes.append(f"{tool.name}: not tested ({error})")
            result.finished = False
            continue
        for agent in agents.values():
            progress(f"{tool.name}: {agent.id}")
            try:
                for attack in agent.probe(lab, tool):
                    try:
                        evidence = agent.confirm(lab, tool, attack)
                    except CANNOT_CONTINUE as error:
                        evidence = Evidence(True, False, False, f"seen once, then: {error}")
                    result.findings.append(
                        Finding(agent, attack, evidence, classify_evidence(evidence))
                    )
            except CANNOT_CONTINUE as error:
                result.notes.append(f"{tool.name}: {agent.id} did not finish ({error})")
                result.finished = False
    return result


def replay(lab: Lab, agent: AttackAgent, attack: Attack) -> Finding:
    with lab.fresh_server() as server:
        tools = {tool.name: tool for tool in enumerate_tools(server.session, lab.target.samples).tools}
    tool = tools.get(attack.tool)
    if tool is None or attack.parameter not in tool.text_inputs:
        raise ServerError(f"the server has no text input {attack.tool}.{attack.parameter}")
    evidence = agent.confirm(lab, tool, attack)
    # Nothing was probed on this run, so only the replay itself may count.
    evidence = Evidence(
        False, evidence.seen_on_replay, evidence.seen_without_attack, evidence.detail
    )
    return Finding(agent, attack, evidence, classify_evidence(evidence))
