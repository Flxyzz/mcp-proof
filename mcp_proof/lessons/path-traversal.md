Lesson: path traversal

Why it is dangerous
  The server joins a name from the caller onto a directory and trusts the
  result. A name such as ../secrets.txt, or a full path, steps out of that
  directory. The caller here is an AI assistant, and it can be talked into
  sending such a name by any web page or document it reads. The attacker then
  gets whatever the server's account can read, or overwrites it.

How to fix it
  root = Path(allowed).resolve()
  path = (root / name).resolve()
  if not path.is_relative_to(root):
      raise ValueError("outside the allowed directory")

  Resolve before checking, and use the resolved path afterwards. Do not search
  the text for "..": full paths and links do not contain it. Do not compare with
  startswith: "notes-private" starts with "notes".

The general lesson
  Check what a value means, not how it is spelled. There are many ways to write
  the same path, and only the resolved one tells you where it leads.
