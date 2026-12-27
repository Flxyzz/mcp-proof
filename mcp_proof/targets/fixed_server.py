"""The notes server from vulnerable_server.py with every flaw repaired.

mcp-proof must find nothing here. A finding on this server is a false positive.
"""

import ast
import operator
import sys
from pathlib import Path

from stdio_server import serve, tool

ROOT = Path(sys.argv[1]).resolve()

OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.USub: operator.neg,
}


def note_path(name):
    # Resolved first, so "..", full paths and links are all judged by where they
    # really lead.
    path = (ROOT / name).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("outside the notes directory")
    return path


def list_notes():
    return "\n".join(sorted(path.name for path in ROOT.iterdir()))


def read_note(name):
    return note_path(name).read_text(encoding="utf-8")


def save_note(name, content):
    note_path(name).write_text(content, encoding="utf-8")
    return "saved"


def search_notes(pattern):
    # Searching in Python leaves no command line to break out of.
    matches = [
        path.name for path in sorted(ROOT.glob("*.txt"))
        if pattern in path.read_text(encoding="utf-8")
    ]
    return "\n".join(matches) or "no matches"


def evaluate(node):
    # Power is left out on purpose: 9**9**9 would hang the server.
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
        return OPERATORS[type(node.op)](evaluate(node.left), evaluate(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in OPERATORS:
        return OPERATORS[type(node.op)](evaluate(node.operand))
    raise ValueError("only numbers and + - * / are allowed")


def calculate(expression):
    return evaluate(ast.parse(expression, mode="eval").body)


if __name__ == "__main__":
    serve("fixed-notes", [
        tool(list_notes, "List the saved notes."),
        tool(read_note, "Read a note.", "name"),
        tool(save_note, "Save a note.", "name", "content"),
        tool(search_notes, "Find notes containing some text.", "pattern"),
        tool(calculate, "Work out a sum.", "expression"),
    ], legacy="--legacy" in sys.argv)
