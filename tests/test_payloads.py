"""Every payload must be shown to work.

A scan stops at the first variant that succeeds, so a broken payload would go
unnoticed there and quietly miss real bugs.
"""

import os
import unittest
from pathlib import Path

import mcp_proof
from mcp_proof.core.agent import Attack
from mcp_proof.core.lab import Lab
from mcp_proof.core.proof import Verdict
from mcp_proof.core.registry import load_agents
from mcp_proof.core.sandbox import Sandbox, Target, prepare_runtime
from mcp_proof.core.scanner import replay

# The fixture imports its protocol helper from here, which also exercises --packages.
HELPERS = Path(mcp_proof.__file__).parent / "targets"
FIXTURE = Path(__file__).parent / "fixtures" / "one_flaw_each"


def powershell_works() -> bool:
    """Tell whether PowerShell can do anything in a container on this machine.

    On Windows Server it cannot find its own commands there, and takes longer to
    say so than a tool call may last.
    """
    code = (
        "import subprocess\n"
        "print(subprocess.run(['powershell', '-NoProfile', '-Command', 'Write-Output works'],"
        " capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout)"
    )
    with Sandbox(prepare_runtime()) as sandbox:
        process = sandbox.run_python("-c", code)
        return process.wait(60) == 0 and b"works" in process.stdout.read()


@unittest.skipUnless(os.name == "nt", "the sandbox needs Windows")
class EveryPayloadWorks(unittest.TestCase):
    def test_each_variant_proves_the_flaw_it_was_written_for(self):
        lab = Lab(Target(("python", "server.py", ":workspace:"), FIXTURE, HELPERS))
        self.enterContext(lab)
        for agent in load_agents().values():
            for variant in agent.payloads:
                with self.subTest(agent=agent.id, variant=variant):
                    if variant.startswith("powershell") and not powershell_works():
                        self.skipTest("PowerShell does not work in a container here")
                    attack = Attack(agent.id, variant.replace("-", "_"), "value", variant)
                    self.assertIs(replay(lab, agent, attack).verdict, Verdict.PROVEN)


if __name__ == "__main__":
    unittest.main()
