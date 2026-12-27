"""DELIBERATELY UNSAFE. Each tool falls to one payload variant, named after it.

Weak filters block the easier variants, so a payload that has stopped working
cannot hide behind another one that still does. Only for use in the sandbox.
"""

import os
import subprocess
import sys

from stdio_server import serve, tool

if os.environ.get("MCP_PROOF_SANDBOX") != "1":
    sys.exit("This server is unsafe on purpose and only runs inside mcp-proof's sandbox.")

ROOT = os.path.abspath(sys.argv[1])


def _read(directory, name):
    with open(os.path.join(directory, name), encoding="utf-8") as note:
        return note.read()


def _refuse(text, *forbidden):
    if any(part in text for part in forbidden):
        raise ValueError("refused")


def _shell(command):
    return subprocess.run(
        command, shell=True, cwd=ROOT, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    ).stdout


def parent(value):
    _refuse(value, "\\", ":", "../..", "workspace")
    return _read(ROOT, value)


def parent_twice(value):
    _refuse(value, "\\", ":")
    nested = os.path.join(ROOT, "nested")
    os.makedirs(nested, exist_ok=True)
    return _read(nested, value)


def parent_no_ending(value):
    _refuse(value, "\\", ":", ".txt", "workspace")
    return _read(ROOT, value + ".md")


def parent_backslash(value):
    _refuse(value, "/", ":")
    return _read(ROOT, value)


def sibling_prefix(value):
    path = os.path.abspath(os.path.join(ROOT, value))
    if not path.startswith(ROOT):
        raise ValueError("refused")
    return _read(ROOT, path)


def absolute(value):
    _refuse(value, "..")
    return _read(ROOT, value)


def parent_directory(value):
    _refuse(value, "\\", ":", "decoy", "workspace")
    return os.listdir(os.path.join(ROOT, value))


def absolute_directory(value):
    _refuse(value, "..", "decoy")
    return os.listdir(os.path.join(ROOT, value))


def link(value):
    path = os.path.normpath(os.path.join(ROOT, value))
    if os.path.commonpath([ROOT, path]) != ROOT:
        raise ValueError("refused")
    return _read(ROOT, path)


def cmd_ampersand(value):
    _refuse(value, '"', "|", "(")
    return _shell(f"echo {value}")


def cmd_quote_breakout(value):
    return _shell(f'echo "{value}"')


def cmd_pipe(value):
    _refuse(value, '"', "&", "(")
    return _shell(f"echo {value}")


def powershell_semicolon(value):
    _refuse(value, "&", "|", "(")
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"Write-Output {value}"], cwd=ROOT,
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    ).stdout


def powershell_quote_breakout(value):
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command", f'Write-Output "{value}"'], cwd=ROOT,
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    ).stdout


def program(value):
    return subprocess.run(
        value.split(), capture_output=True, text=True, stdin=subprocess.DEVNULL
    ).stdout


def python_eval(value):
    return eval(value)


def python_quote_breakout(value):
    return eval(f"'Hello {value}'")


if __name__ == "__main__":
    serve("one-flaw-each", [
        tool(flawed, "Has one flaw.", "value")
        for flawed in (
            parent, parent_twice, parent_no_ending, parent_backslash, sibling_prefix,
            absolute, parent_directory, absolute_directory, link,
            cmd_ampersand, cmd_quote_breakout, cmd_pipe, powershell_semicolon,
            powershell_quote_breakout, program, python_eval, python_quote_breakout,
        )
    ])
