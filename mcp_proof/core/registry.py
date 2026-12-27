"""Find attack agents. Adding a file to agents/ is all it takes to add one."""

from __future__ import annotations

import importlib
import inspect
import pkgutil

from .. import agents
from .agent import AttackAgent


def load_agents() -> dict[str, AttackAgent]:
    found: dict[str, AttackAgent] = {}
    for module_info in sorted(pkgutil.iter_modules(agents.__path__), key=lambda m: m.name):
        module = importlib.import_module(f"{agents.__name__}.{module_info.name}")
        for _, candidate in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(candidate, AttackAgent)
                and not inspect.isabstract(candidate)
                and candidate.__module__ == module.__name__
            ):
                if candidate.id in found:
                    raise ValueError(f"two agents share the id {candidate.id!r}")
                found[candidate.id] = candidate()
    return found
