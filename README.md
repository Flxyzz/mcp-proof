# mcp-proof

A security scanner for MCP servers. It attacks a copy of your server in a sandbox, reports the
holes it can prove, and explains how to fix them.

Use it only on servers you own or are authorised to test.

```text
[PROVEN] Command execution  (OWASP MCP05, CWE-78)
  Where:  search_notes, input pattern
  Shown:  a program planted in the sandbox was run by the server
  Fix:    Pass arguments as a list with no shell, and never evaluate input as code.
  Replay (PowerShell):
    py -3.14 -m mcp_proof replay --agent=command-execution --tool=search_notes ...
```

A [2026 study of eight MCP scanners](https://arxiv.org/abs/2607.11086) checked a sample of
their alerts by hand and found that fewer than half were real. mcp-proof reports an attack only
after seeing it work.

## What it does

mcp-proof lists a server's tools, then sends attack payloads to each text input. It looks for
two weaknesses in v0.1:

- **Path traversal:** a tool reads, lists, creates, changes or deletes a file outside its workspace.
  This includes the two tricks that got past the reference filesystem server in 2025: a
  neighbouring folder with a similar name (CVE-2025-53110) and a link (CVE-2025-53109).
- **Command and code execution:** a tool runs a program that the caller chose.

When an attack works, it is repeated in a new sandbox before it is reported. Each finding gets
one of these labels:

| Label | Meaning |
| --- | --- |
| Proven | The attack worked again in a new sandbox, and a harmless call did not have the same effect. |
| Likely | The effect was real, but it could not be repeated, or a harmless call caused it too. |
| Info | A replay did not reproduce the finding. |

Every finding comes with a fix and a command that replays it. The report also explains each kind
of weakness and lists the inputs it could not test.

## How to run it

You need Windows and Python 3.11 or later. Docker and administrator rights are not needed. Clone
this repository; there is nothing to install. mcp-proof is not on PyPI, so anything called
`mcp-proof` there is not this project.

Never run `py -m mcp_proof` from inside the directory you are testing. Python would load that
directory's files before the sandbox exists.

From this directory, scan the vulnerable example server:

```powershell
py -m mcp_proof scan --project mcp_proof\targets -- python vulnerable_server.py :workspace:
```

It takes about 10 seconds and proves four planted holes. `fixed_server.py` in the same
directory has them repaired, and comes back with none.

A server built on the official MCP SDK needs its packages too:

```powershell
py -m mcp_proof scan --project C:\my-server --packages C:\my-server\.venv\Lib\site-packages -- python server.py :workspace:
```

Run that with the Python version the packages were installed for, for example
`py -3.14 -m mcp_proof`. Everything after `--` is the command that starts the server. The
script path is relative to `--project`. `:workspace:` becomes the sandbox directory that the
server is supposed to stay in, so put it where you would normally pass the server its folder.

To repeat one finding, paste the replay command from the report. It looks like this:

```powershell
py -m mcp_proof replay --agent=ID --tool=TOOL --parameter=INPUT --variant=NAME --project=C:\my-server -- python server.py :workspace:
```

The exit code is 0 when nothing serious was found, 1 for a Proven or Likely finding, and 2 when
the scan could not run, did not finish, or could not test any tool properly. `replay` returns 1 only when the
finding is Proven again.

## Settings

| Option | Use |
| --- | --- |
| `--project DIR` | The directory that holds the server. Required. |
| `--packages DIR` | Python packages the server imports, such as `.venv\Lib\site-packages`. |
| `--env NAME=VALUE` | A variable the server needs. Repeat it for more. Use fake values. |
| `--sample TOOL.INPUT=VALUE` | A realistic value for an input, for tools that refuse a made-up one, such as `calculate.expression=1+1`. |
| `--time-limit MINUTES` | Stop testing after this long and report what was found. The default is 60. |
| `--allow-saved-variables` | Scan even though secrets saved with `setx` are readable. See below. |

Replay commands print `--env` names with `VALUE` in place of what you typed, so fill those
in again.

## How the sandbox works

The server runs in a Windows AppContainer, where the kernel refuses any file or network access
that was not granted. It gets a copy of the project, a separate copy of Python and a set of
decoy files with fake secrets. Your environment variables are not passed on. Files whose names
look like secrets, such as `.env`, `*.pem` and `credentials`, are left out of the copy and
listed in the report. A secret inside a file with an ordinary name is copied, so check first.

The server and everything it starts share a limit of 512 MB of memory and 16 processes. They are
killed and their files deleted when each test ends.

Before every scan, mcp-proof tries to escape from its own sandbox. If any attempt works, or the
network block cannot be confirmed, it stops and your server is never started. Being offline can
cause this.

Windows lets every AppContainer read the variables you saved with `setx` or in System
Properties. If the name of one looks like a secret, such as `OPENAI_API_KEY`, mcp-proof stops
and tells you. `--allow-saved-variables` accepts the risk.

## Adding an attack agent

1. Add a file to `mcp_proof/agents/` with a class that extends `PayloadAgent`. Extend
   `AttackAgent` instead if sending payloads to text inputs does not fit.
2. Set `id`, `title`, `reference`, `fix` and `payloads`, and write `observe()`,
   which returns the proof it saw or `None`.
3. Put the lesson in `mcp_proof/lessons/<id>.md`.

The scanner finds the file by itself.

## How to run the tests

```powershell
py -m unittest
```

Some tests start real sandboxes.

## Limits of v0.1

- It runs on Windows and tests Python servers that talk over stdio.
- It tests tools only. Resources and prompts are mentioned in the report but not attacked.
- It tests top-level text inputs and lists of text. An input declared as a number is not sent
  text. Text inside nested objects, or behind a `$ref` in the schema, is not tested.
- It looks for decoy secrets as plain text and as base64. A server that returns them in another
  form, for example compressed or encrypted, is missed.
- The server can still read `C:\Windows`, `C:\Program Files` and any other directory that an
  installer opened to every AppContainer. It has no network to send them over.
- On some versions of Windows, sandboxed programs cannot open `NUL`. mcp-proof works around it
  for Python, but a shell command that ends in `> nul` fails there.
- On Windows Server, PowerShell barely works inside an AppContainer, so holes in tools that call
  PowerShell can be missed there. On Windows 11 they are found.
- The server may be able to open named pipes that other programs on your machine leave open to
  AppContainers.
- It has been tried with version 1.27.0 of the official MCP SDK, and not yet with 2.x.
- If you end mcp-proof from Task Manager, it leaves its last `mcp-proof-run-*` directory in
  your temp directory. You can delete it.
- A clean result means these checks found nothing. It does not mean the server is safe.

## Reporting what you find

If you find a bug in someone else's server, tell its maintainer privately and give them time to
fix it before you say anything in public. This project does not publish unfixed bugs.

If you find a way for a tested server to get out of the sandbox, or to make mcp-proof itself run
something, please do not open a public issue. See [SECURITY.md](SECURITY.md).

## What comes next

- **v0.2:** static checks for tool poisoning, a warning when a tool changes between scans, text
  inside nested inputs, and HTML and SARIF reports.
- **v0.3:** a test of how often a real assistant obeys an injected instruction.
- **v0.4:** a public benchmark against real, already fixed vulnerabilities and known safe
  servers.

## Licence

MIT. See [LICENSE](LICENSE).
