# Security

## Report a problem in mcp-proof

Please do not open a public issue. Use **Report a vulnerability** on the Security tab of this
repository, which only the author can read. Say what you did, what happened, and which versions of
Windows and Python you used.

These matter most:

- A server under test that reads, writes or connects to anything outside its sandbox, beyond the
  limits listed in the README.
- A server under test that makes the scanner itself run something, for example through a tool name
  in a replay command.
- A scan that starts a server although the isolation check failed.

A weakness the scanner misses, or reports wrongly, is an ordinary bug. Open a normal issue for it,
without naming a server whose maintainer has not fixed the problem yet.

The servers in `mcp_proof/targets/` and `tests/fixtures/` are unsafe on purpose. Do not report
those, and do not connect them to a real assistant.

## Found a problem in someone else's server?

Tell its maintainer privately and give them time to fix it. Do not post the finding here.
