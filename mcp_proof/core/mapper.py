"""Describe what a server exposes, without judging it."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace

from .sandbox import HARMLESS_FILE, TargetError


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    schema: dict
    fingerprint: str
    text_inputs: tuple[str, ...]
    # Inputs that could carry text the agents cannot reach yet.
    untested_inputs: tuple[str, ...] = ()
    # Values the user gave for inputs that a made-up one would not satisfy.
    samples: dict = field(default_factory=dict)

    def harmless_arguments(self) -> dict:
        """Arguments an ordinary caller might send.

        Text inputs name a file that exists, so that a tool taking a path gets
        far enough to reach the code under test.
        """
        required = self.schema.get("required")
        required = required if isinstance(required, list) else []
        return {
            name: self.samples[name] if name in self.samples else _sample_value(schema)
            for name, schema in _properties(self.schema).items()
            if name in required or name in self.text_inputs or name in self.samples
        }

    def harmless_arguments_for(self, parameter: str) -> dict:
        """Harmless arguments that take nothing from the server for one input.

        A schema may give the attack itself as its default, and comparing the
        attack with itself would make a real hole look like normal behaviour.
        """
        value = self.samples.get(parameter, HARMLESS_FILE)
        return self.arguments_with(parameter, value)

    def arguments_with(self, parameter: str, value: str | list) -> dict:
        schema = _properties(self.schema).get(parameter, {})
        return self.harmless_arguments() | {parameter: _fit(schema, value)}


@dataclass
class ServerMap:
    name: str
    version: str
    protocol: str
    tools: list[Tool] = field(default_factory=list)


def _properties(schema: dict) -> dict:
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return {}
    return {
        name: value if isinstance(value, dict) else {}
        for name, value in properties.items()
    }


def _choices(schema: dict) -> list[dict]:
    # Optional parameters commonly arrive as anyOf [string, null].
    for key in ("anyOf", "oneOf"):
        if isinstance(schema.get(key), list):
            return [choice for choice in schema[key] if isinstance(choice, dict)]
    return []


def _declares(schema: dict, wanted: str) -> bool:
    declared = schema.get("type")
    return declared == wanted or (isinstance(declared, list) and wanted in declared)


def _accepts(schema: dict, wanted: str) -> bool:
    return any(_declares(option, wanted) for option in [schema, *_choices(schema)])


def _takes_text(schema: dict) -> bool:
    # An undeclared type is probed too: a server that forgot to say what it
    # accepts is unlikely to be checking it.
    if not schema.get("type") and not _choices(schema) and "$ref" not in schema:
        return True
    if _accepts(schema, "string"):
        return True
    # An optional list of strings keeps its items inside the anyOf choice.
    return any(
        _declares(option, "array")
        and isinstance(option.get("items"), dict)
        and _accepts(option["items"], "string")
        for option in [schema, *_choices(schema)]
    )


def _fit(schema: dict, value: str | list) -> str | list:
    """Put a piece of text in a list if that is the only thing the input takes."""
    only_list = not _accepts(schema, "string") and _accepts(schema, "array")
    return [value] if only_list and not isinstance(value, list) else value


def _may_hide_text(schema: dict) -> bool:
    plain = {"integer", "number", "boolean", "null"}
    choices = _choices(schema)
    for option in [schema, *choices]:
        declared = option.get("type")
        if option is schema and choices and declared is None:
            continue
        declared = declared if isinstance(declared, list) else [declared]
        if not all(isinstance(kind, str) and kind in plain for kind in declared):
            return True
    return False


def _sample_value(schema: dict):
    if schema.get("default") is not None:
        return schema["default"]
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    if _accepts(schema, "string"):
        return HARMLESS_FILE
    for kind, value in (("integer", 1), ("number", 1), ("boolean", False), ("object", {})):
        if _accepts(schema, kind):
            return value
    if _accepts(schema, "array"):
        return [HARMLESS_FILE] if _takes_text(schema) else []
    return HARMLESS_FILE


def describe_tool(raw: dict) -> Tool:
    schema = raw.get("inputSchema")
    schema = schema if isinstance(schema, dict) else {}
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"))
    return Tool(
        name=raw["name"],
        description=str(raw.get("description") or ""),
        schema=schema,
        fingerprint=hashlib.sha256(canonical.encode()).hexdigest()[:16],
        text_inputs=tuple(
            name for name, value in _properties(schema).items() if _takes_text(value)
        ),
        untested_inputs=tuple(
            name for name, value in _properties(schema).items()
            if not _takes_text(value) and _may_hide_text(value)
        ) + tuple(f"({key})" for key in ("allOf", "anyOf", "oneOf", "$ref") if key in schema),
    )


def _with_samples(tools: list[Tool], samples: dict[tuple[str, str], str]) -> list[Tool]:
    known = {(tool.name, name) for tool in tools for name in _properties(tool.schema)}
    for tool_name, name in samples:
        if (tool_name, name) not in known:
            raise TargetError(f"--sample: the server has no input {tool_name}.{name}")

    def read(tool, name, value):
        # Text stays as typed. Anything else is written the way JSON writes it.
        schema = _properties(tool.schema)[name]
        if _accepts(schema, "string") or not (_choices(schema) or "type" in schema):
            return value
        try:
            return _fit(schema, json.loads(value))
        except (ValueError, RecursionError):
            return _fit(schema, value)

    return [
        replace(tool, samples={
            name: read(tool, name, value)
            for (tool_name, name), value in samples.items() if tool_name == tool.name
        })
        for tool in tools
    ]


def enumerate_tools(session, samples: dict[tuple[str, str], str] | None = None) -> ServerMap:
    return ServerMap(
        name=str(session.server_info.get("name") or "unnamed server"),
        version=str(session.server_info.get("version") or "unknown version"),
        protocol="2026-07-28" if session.modern else "initialize handshake",
        tools=_with_samples(
            [describe_tool(raw) for raw in session.list_tools()], samples or {}
        ),
    )
