"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .core.agent import Attack
from .core.client import ServerError
from .core.lab import Lab
from .core.proof import Verdict
from .core.registry import load_agents
from .core.report import format_finding, format_report, printable, started_as_command
from .core.sandbox import (
    SandboxUnavailable, Target, TargetError, find_exposed_secrets,
)
from .core.scanner import replay, scan

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def _minutes(text: str) -> float:
    minutes = float(text)
    # Written this way round because every comparison with nan is false.
    if not 0 < minutes < 100_000:
        raise ValueError
    return minutes


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_proof",
        description="Test an MCP server you own, or are authorised to test, in a sandbox.",
        epilog="Example: py -m mcp_proof scan --project C:\\my-server -- "
               "python server.py :workspace:",
    )
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--project", type=Path, required=True,
        help="directory holding the server; a copy goes in the sandbox",
    )
    shared.add_argument(
        "--packages", type=Path,
        help="directory of Python packages the server needs, such as Lib\\site-packages",
    )
    shared.add_argument(
        "--env", action="append", default=[], metavar="NAME=VALUE",
        help="variable for the server; use fake values, never a real secret",
    )
    shared.add_argument(
        "--sample", action="append", default=[], metavar="TOOL.INPUT=VALUE",
        help="realistic value for an input, for tools that refuse a made-up one",
    )
    shared.add_argument(
        "--time-limit", type=_minutes, default=60, metavar="MINUTES",
        help="stop testing after this long and report what was found (default: 60)",
    )
    shared.add_argument(
        "--allow-saved-variables", action="store_true",
        help="run even though the server could read secrets saved with setx",
    )
    commands = parser.add_subparsers(dest="action", required=True)
    usage = "%(prog)s [options] -- python server.py [arguments]"
    commands.add_parser(
        "scan", parents=[shared], usage=usage, help="look for weaknesses and prove them",
        epilog=":workspace: in the arguments becomes the directory the server should stay in.",
    )
    again = commands.add_parser(
        "replay", parents=[shared], usage=usage, help="repeat one finding from a scan"
    )
    for name in ("--agent", "--tool", "--parameter", "--variant"):
        again.add_argument(name, required=True)
    return parser


def _read_environment(entries: list[str]) -> dict[str, str]:
    environment = {}
    for entry in entries:
        name, separator, value = entry.partition("=")
        if not name or not separator:
            raise TargetError(f"--env needs NAME=VALUE, got {entry!r}")
        environment[name] = value
    return environment


def _read_samples(entries: list[str]) -> dict[tuple[str, str], str]:
    samples = {}
    for entry in entries:
        place, separator, value = entry.partition("=")
        tool, dot, name = place.rpartition(".")
        if not (separator and dot and tool and name):
            raise TargetError(f"--sample needs TOOL.INPUT=VALUE, got {entry!r}")
        samples[tool, name] = value
    return samples


def _require_safe_start(project: Path):
    # With -m, Python looks for modules in the current directory first, so a
    # hostile project could supply its own argparse.py and run outside the
    # sandbox. This check is too late to stop that. It stops the habit.
    if Path.cwd().resolve() == project and not started_as_command():
        raise TargetError(
            "do not start mcp-proof from inside the project it tests. Python would load "
            "that project's files outside the sandbox. Change to another directory."
        )


def _require_no_exposed_secrets():
    names = find_exposed_secrets() if os.name == "nt" else []
    if names:
        raise SandboxUnavailable(
            "Windows lets a sandboxed server read your saved user variables, and these "
            f"look like secrets: {', '.join(names)}. The server has no network to send "
            "them over. Remove them, or accept this with --allow-saved-variables."
        )


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    # Split by hand so that options meant for the server are never parsed as ours.
    split = arguments.index("--") if "--" in arguments else len(arguments)
    options = _build_parser().parse_args(arguments[:split])
    # Text from a server may not fit the console's code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    def progress(message):
        print(f"  {printable(message)}", file=sys.stderr, flush=True)

    try:
        target = Target(
            command=tuple(arguments[split + 1:]),
            project=options.project.resolve(),
            packages=options.packages.resolve() if options.packages else None,
            environment=_read_environment(options.env),
            samples=_read_samples(options.sample),
            allow_saved_variables=options.allow_saved_variables,
        )
        _require_safe_start(target.project)
        agents = load_agents()
        if not options.allow_saved_variables:
            _require_no_exposed_secrets()
        if options.action == "replay":
            agent = agents.get(options.agent)
            if agent is None or options.variant not in getattr(agent, "payloads", {}):
                raise TargetError(f"unknown agent or variant: {options.agent}, {options.variant}")
            attack = Attack(agent.id, options.tool, options.parameter, options.variant)
            with Lab(target, options.time_limit * 60) as lab:
                finding = replay(lab, agent, attack)
            print(format_finding(finding, target))
            return EXIT_FOUND if finding.verdict is Verdict.PROVEN else EXIT_CLEAN

        print("Checking that the sandbox holds, then testing:", file=sys.stderr, flush=True)
        with Lab(target, options.time_limit * 60) as lab:
            result = scan(lab, agents, progress)
        print(format_report(result, target))
        if any(finding.verdict is not Verdict.INFO for finding in result.findings):
            return EXIT_FOUND
        # A scan that tested nothing, or gave up, must not turn a build green.
        return EXIT_CLEAN if result.working_tools and result.finished else EXIT_ERROR
    except (TargetError, ServerError, SandboxUnavailable, OSError) as error:
        # The message can quote the server. Marking every further line as a quote
        # keeps it from posing as a report of ours.
        first, *quoted = str(error).splitlines() or [""]
        print(printable(f"error: {first}", limit=1000), file=sys.stderr)
        for line in [line for line in quoted if line.strip()][:20]:
            print(printable(f"  | {line}", limit=1000), file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        # Sandboxes are already gone by now; each one cleans up as it unwinds.
        print("stopped before the scan was complete", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
