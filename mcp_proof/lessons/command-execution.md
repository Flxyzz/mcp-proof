Lesson: command execution

Why it is dangerous
  The server builds a command or an expression out of text from the caller, then
  hands it to something that runs code. Characters such as & and " stop being
  data and become instructions. Whoever controls that text can do anything the
  server's account can do: read keys, change files, install software.

How to fix it
  Run programs with a list of arguments and no shell:
      subprocess.run(["findstr", "/L", "/C:" + pattern, "notes.txt"])
  Better still, do the work in your own language and start no program at all.
  Never pass input to eval or exec. Parse it, and allow only what you expect.

  Escaping quotes by hand is not a fix. The rules differ between shells, and one
  missed case is enough. A list does not protect .bat and .cmd files either:
  Windows runs those through a shell whatever you ask for.

The general lesson
  Keep data and code apart. If input is ever read by an interpreter, assume the
  person who wrote the input is writing your program.
