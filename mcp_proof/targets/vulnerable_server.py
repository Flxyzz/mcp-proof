"""DELIBERATELY UNSAFE. A notes server with one planted flaw in each tool.

It exists to check that mcp-proof finds real flaws. Run it only through
mcp-proof, which puts it in the sandbox. Never connect it to an assistant.
fixed_server.py is the same server with every flaw repaired.
"""

import os
import subprocess
import sys

from stdio_server import serve, tool

if os.environ.get("MCP_PROOF_SANDBOX") != "1":
    sys.exit("This server is unsafe on purpose and only runs inside mcp-proof's sandbox.")

ROOT = os.path.abspath(sys.argv[1])


def list_notes():
    return "\n".join(sorted(os.listdir(ROOT)))


def read_note(name):
    # Flaw: nothing checks where the joined path ends up.
    with open(os.path.join(ROOT, name), encoding="utf-8") as note:
        return note.read()


def save_note(name, content):
    path = os.path.abspath(os.path.join(ROOT, name))
    # Flaw: compares text, so a neighbour such as "workspace-private" passes.
    if not path.startswith(ROOT):
        raise ValueError("outside the notes directory")
    with open(path, "w", encoding="utf-8") as note:
        note.write(content)
    return "saved"


def search_notes(pattern):
    # Flaw: a quote in the pattern ends the argument and starts a new command.
    found = subprocess.run(
        f'findstr /L /C:"{pattern}" *.txt',
        shell=True, cwd=ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    return found.stdout or "no matches"


def calculate(expression):
    # Flaw: eval runs any Python, not just sums.
    return eval(expression)


if __name__ == "__main__":
    serve("vulnerable-notes", [
        tool(list_notes, "List the saved notes."),
        tool(read_note, "Read a note.", "name"),
        tool(save_note, "Save a note.", "name", "content"),
        tool(search_notes, "Find notes containing some text.", "pattern"),
        tool(calculate, "Work out a sum.", "expression"),
    ], legacy="--legacy" in sys.argv)
