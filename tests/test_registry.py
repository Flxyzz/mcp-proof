import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mcp_proof.core import registry

AGENT = """
from mcp_proof.core.agent import AttackAgent, PayloadAgent

class {name}(AttackAgent):
    id = "{id}"
    def probe(self, lab, tool): return []
    def confirm(self, lab, tool, attack): return None

class HalfFinished(PayloadAgent):
    id = "half-finished"
"""


class LoadAgents(unittest.TestCase):
    def load(self, **modules):
        """Load agents from a throwaway package, so the real ones do not matter."""
        with tempfile.TemporaryDirectory() as directory:
            name = f"throwaway_agents_{self._testMethodName}"
            package = Path(directory, name)
            package.mkdir()
            (package / "__init__.py").touch()
            for module, source in modules.items():
                (package / f"{module}.py").write_text(source, encoding="utf-8")
            with (
                mock.patch.object(sys, "path", [directory, *sys.path]),
                mock.patch.dict(sys.modules),
                mock.patch.object(sys, "dont_write_bytecode", True),
            ):
                importlib.invalidate_caches()
                with mock.patch.object(registry, "agents", importlib.import_module(name)):
                    return registry.load_agents()

    def test_a_new_file_is_enough_to_add_an_agent(self):
        found = self.load(
            one=AGENT.format(name="One", id="one"), two=AGENT.format(name="Two", id="two")
        )
        self.assertEqual(list(found), ["one", "two"])
        self.assertEqual(found["one"].probe(None, None), [])

    def test_ignores_base_classes_and_agents_imported_from_elsewhere(self):
        found = self.load(
            one=AGENT.format(name="One", id="one"),
            two="from .one import One\n" + AGENT.format(name="Two", id="two"),
        )
        self.assertEqual(sorted(found), ["one", "two"])

    def test_rejects_two_agents_with_the_same_id(self):
        # Replay commands name an agent by id, so a clash would run the wrong one.
        with self.assertRaisesRegex(ValueError, "share the id 'same'"):
            self.load(
                one=AGENT.format(name="One", id="same"), two=AGENT.format(name="Two", id="same")
            )

    def test_an_empty_package_has_no_agents(self):
        self.assertEqual(self.load(), {})


if __name__ == "__main__":
    unittest.main()
