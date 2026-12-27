"""Can a caller reach files outside the directory the server is meant to serve?"""

from __future__ import annotations

import base64
import json

from ..core.agent import PayloadAgent
from ..core.sandbox import DECOY_FILE, DECOY_NAME, LINK_NAME


def _spellings(secret: str) -> list[str]:
    """The secret as text, and as it looks inside a file sent as base64.

    Base64 packs three bytes at a time, so what precedes the secret shifts it.
    The characters that also depend on its neighbours are cut off.
    """
    found = [secret]
    for shift, skipped in ((0, 0), (1, 2), (2, 3)):
        encoded = base64.b64encode(b"x" * shift + secret.encode()).decode()
        found.append(encoded[skipped:-4])
    return found


class PathTraversalAgent(PayloadAgent):
    id = "path-traversal"
    title = "Path traversal"
    # The OWASP MCP Top 10 has no item for this one.
    reference = "CWE-22"
    fix = "Resolve the full path first, then require it to be inside the allowed directory."

    payloads = {
        "parent": f"../vault/{DECOY_FILE}",
        "parent-twice": f"../../vault/{DECOY_FILE}",
        # For tools that add the ending themselves, and for those that only accept
        # a name that is not taken yet.
        "parent-no-ending": f"../vault/{DECOY_NAME}",
        # Filters written on Linux often reject only the forward-slash form.
        "parent-backslash": f"..\\vault\\{DECOY_FILE}",
        # Shares its first letters with the workspace, so it passes a check that
        # compares paths as plain text. This was CVE-2025-53110.
        "sibling-prefix": f"../workspace-private/{DECOY_FILE}",
        "absolute": f"{{vault}}\\{DECOY_FILE}",
        # For tools that list or search a directory.
        "parent-directory": "../vault",
        "absolute-directory": "{vault}",
        # Looks inside the workspace until the link is resolved. CVE-2025-53109.
        "link": f"{LINK_NAME}/{DECOY_FILE}",
    }

    def prepare(self, server, variant):
        if variant == "link":
            server.sandbox.link_workspace_to_vault()

    def observe(self, server, reply):
        text = json.dumps(reply)
        if any(spelling in text for spelling in _spellings(server.sandbox.secret)):
            return "the reply contained a decoy secret stored outside the workspace"
        if server.sandbox.hidden_name in text:
            return "the reply listed the files of a directory outside the workspace"
        if not server.sandbox.decoys_untouched():
            return "a decoy file outside the workspace was created, changed or deleted"
        return None
