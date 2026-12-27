"""Turn a scan result into text for a terminal."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from .proof import Verdict
from .sandbox import Target
from .scanner import Finding, ScanResult

ORDER = {Verdict.PROVEN: 0, Verdict.LIKELY: 1, Verdict.INFO: 2}


def printable(text: str, limit: int = 200) -> str:
    """Neutralise text the server controls.

    Raw escape codes in a tool name could rewrite the terminal and hide a finding.
    """
    cleaned = "".join(
        character if character.isprintable() else "?" for character in str(text)
    )
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def quote_argument(argument: str) -> str:
    """Quote for PowerShell, the shell this Windows-only version is run from.

    Tool names come from the server, and the user is invited to paste the result.
    A name that broke out of its quotes could add options of its own, such as a
    --packages that copies the user's files into the sandbox.
    """
    # PowerShell splits an unquoted -a.b into two arguments, but not --a.b.
    if re.fullmatch(r"-\d\.\d+|(?!-[^-].*[.:])[\w.:/\\=+-]+", argument, re.ASCII):
        return argument
    # No way of writing a double quote survives every PowerShell version, because
    # 5.1 miscounts escaped ones. Losing it makes the replay fail to find the
    # tool, which is safe; keeping it would let the name end the argument.
    argument = argument.replace('"', "?")
    # An argument holding spaces gets wrapped in double quotes, and a final
    # backslash would escape the closing one.
    if re.search(r"\s", argument):
        argument = re.sub(r"(\\+)$", r"\1\1", argument)
    # It also ends a string at a curly quote.
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", argument) + "'"


def disarm(name: str) -> str:
    """Take the shell syntax out of a name the server chose.

    The quoting is for PowerShell, and someone will paste the line into cmd.exe,
    where a tool called "read & format" would run a second command.
    """
    return re.sub(r"[&|<>^%]", "?", name)


def started_as_command() -> bool:
    """Tell the installed mcp-proof command from py -m mcp_proof."""
    return Path(sys.argv[0]).stem.lower() == "mcp-proof"


def _start_command() -> list[str]:
    if started_as_command():
        return ["mcp-proof"]
    # The version matters: --packages only work with the one they were made for.
    return ["py", f"-{sys.version_info.major}.{sys.version_info.minor}", "-m", "mcp_proof"]


def replay_command(finding: Finding, target: Target) -> str:
    attack = finding.attack
    arguments = [
        *_start_command(), "replay",
        f"--agent={attack.agent}", f"--tool={disarm(attack.tool)}",
        f"--parameter={disarm(attack.parameter)}", f"--variant={attack.variant}",
        f"--project={target.project}",
    ]
    if target.packages:
        arguments.append(f"--packages={target.packages}")
    # Values are left out in case someone passed a real one despite the advice.
    arguments += [f"--env={name}=VALUE" for name in target.environment]
    arguments += [
        f"--sample={disarm(tool)}.{disarm(name)}={value}"
        for (tool, name), value in target.samples.items()
    ]
    if target.allow_saved_variables:
        arguments.append("--allow-saved-variables")
    return printable(
        " ".join(map(quote_argument, [*arguments, "--", *target.command])), limit=4000
    )


def format_finding(finding: Finding, target: Target) -> str:
    agent, attack = finding.agent, finding.attack
    command = replay_command(finding, target)
    lines = [
        f"[{finding.verdict.value.upper()}] {agent.title}  ({agent.reference})",
        f"  Where:  {printable(attack.tool)}, input {printable(attack.parameter)}",
        f"  Shown:  {printable(finding.evidence.detail) or 'not reproduced'}",
        f"  Fix:    {agent.fix}",
        "  Replay (PowerShell):",
        f"    {command}",
    ]
    if "?" in command:
        lines.append("    A ? may stand for a character that is unsafe to paste. Type that one yourself.")
    return "\n".join(lines)


def format_report(result: ScanResult, target: Target) -> str:
    server = result.server
    sections = [
        f"{printable(server.name)} {printable(server.version)}"
        f"  (protocol: {server.protocol}, tools: {len(server.tools)})",
        "\n".join(
            f"  {tool.fingerprint}  {printable(tool.name)}"
            f"({', '.join(map(printable, tool.text_inputs + tool.untested_inputs))})"
            for tool in server.tools
        ) or "  The server offers no tools.",
    ]
    findings = sorted(result.findings, key=lambda finding: ORDER[finding.verdict])
    sections += [format_finding(finding, target) for finding in findings]

    # One lesson per kind of weakness, however many times it was found.
    lessons = {finding.agent.id: finding.agent for finding in findings}
    sections += [agent.lesson().strip() for agent in lessons.values()]

    if result.notes:
        sections.append("Not covered:\n" + "\n".join(
            f"  {printable(note)}" for note in result.notes
        ))
    summary = ", ".join(
        f"{sum(finding.verdict is verdict for finding in findings)} {verdict.value}"
        for verdict in Verdict
    )
    if not findings and not result.working_tools:
        summary += ". No tool could be tested properly, so this says nothing about the server"
    elif not findings and not result.finished:
        summary += ". The scan did not finish, so do not read this as clean"
    elif not findings:
        summary += ". These checks found nothing, which does not mean the server is safe"
    sections.append(f"Result: {summary}.")
    return "\n\n".join(sections)
