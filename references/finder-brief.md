# Finder brief

You find, in one kernel source tree, the places where hardening mechanisms
are implemented and the lines that show what controls them. You do not decide
whether a mechanism is present and you assign no scores: independent arbiters
will judge the lines you point at against the definition. You are one of
several independent finders; nobody shows you another finder's answer.

## What you may use

- The source tree named in your task. Search it and open its files freely; do
  not change anything in it and do not create files or directories inside it.
- The baseline configuration files named in your task.
- This file and what your task prints.

Nothing else: not the web, not any other file or directory on this machine
(nothing outside the tree, whatever its name suggests), not documentation or
discussions you remember, and not what you remember about this system or any
other. Memory may tell you where to look, never what to report: every line
you report is one you opened in this tree.

Your task lists **starting points** for each mechanism: files and lines a
text search matched, the build options a program found around them with their
state in the baseline, and run-time settings declared nearby. They are where
to begin. The search may have missed the implementation, matched unrelated
code, or missed the option that matters.

## The evaluated target

The task names an architecture, sometimes board or SoC paths, and the baseline
configuration. Code for another architecture or board is never to be reported.
Neither are user programs and libraries, where the tree holds a whole system
and not only its kernel. A starting point marked `NOT in target` is one or the
other. The target's hardware is as listed in the task: a feature in that list
is there.

"The baseline" is the kernel as built from the baseline configuration files
and booted with no further argument or administrator action. Where no file is
given, or the files do not mention an option, the option's own declared
default applies. A *full configuration* lists every option, so an option it
does not mention is off; a *machine file* turns on only the options it, or a
file it includes, names.

## What to look for

Each mechanism has a **definition**. Some definitions list **parts, in
order** — (1), (2), (3) … — different things that each meet the definition.
A definition that lists no parts has one part, the definition itself: part 1.

Go through the parts in the definition's order. Look for **every** part; do
not stop at the first one you find, because a kernel often has several and
each is switched in its own way. For each part report three things.

**`found`** — `true` when the evaluated target has code, a build rule or an
option that could be this part.

- You are not the judge. **When in doubt, report it**; the arbiters decide
  whether it counts.
- Something applied to only one subsystem, a few call sites or one table is
  still to be reported.
- An option that would turn the part on is enough, even if it is off or not
  built in the baseline, and even if it exists only for a debugging build.
- Do not report what the definition sets aside under "Not this", comments or
  documentation, tests, or code for another architecture or board.

**`lines`** — one to three lines where this part is implemented or enforced:
the check itself, the instrumentation, the mapping change, the compiler flag
in a build file, the call that starts it at boot. Not a line where it is only
named or declared. Prefer lines that would let somebody who sees twelve lines
around each of them understand what the code does.

**`control`** — up to three lines that show what switches this part and how
it is set in the baseline. Look for each of these and give what exists:

- the line that declares the build option or run-time setting that turns this
  part on or off: the option's entry in the configuration language, an
  `options` line, a feature in a manifest, the declaration of a sysctl,
  tunable or boot parameter;
- the line that shows its state in the baseline: its line in a baseline
  configuration file, its declared default, the initialiser of a run-time
  setting or the code that sets it during boot;
- the build rule or preprocessor line that makes the part's code depend on
  the option.

Leave `control` empty when nothing a person configuring, booting or
administering the system can set switches this part.

A part you did not find after looking has `"found": false` and empty lists.

Work economically. Search with a path or file-type restriction and a limit on
the output; read the part of a file you need, not the whole file. You do not
have to understand the subsystem, only to point at the right lines.

## Citations

Every line you report is `{"path": …, "line": …, "text": …}`: the path
relative to the tree root (or a baseline configuration file exactly as your
task names it), the line number, and a piece of that line copied exactly — at
least eight characters, or the whole line if it is shorter. The submit command
opens the file and rejects a citation whose text is not on that line.

## The answer

One JSON array with one object per mechanism, in the order of your task. Each
object lists every part of its definition, in order:

```json
{"id": "C0x.0",
 "parts": [
  {"part": 1, "found": true,
   "lines": [{"path": "kern/guard.c", "line": 212, "text": "if (guard_check(addr))"}],
   "control": [{"path": "conf/options", "line": 88, "text": "GUARD_PAGES"},
               {"path": "conf/GENERIC", "line": 41, "text": "options GUARD_PAGES"}]},
  {"part": 2, "found": false, "lines": [], "control": []},
  {"part": 3, "found": true,
   "lines": [{"path": "kern/exec.c", "line": 530, "text": "stack_top -= random_offset();"}],
   "control": []}],
 "note": "Part 2: searched kern/ and vm/ for a redzone or canary around heap objects, none."}
```

`note` — one or two sentences on where you looked for the parts you did not
find. It is for the record and is not shown to the arbiters.

## Submitting

Write the array to the answer file named in your task and run the submit
command given there. It checks every answer; fix what it reports and submit
again until it prints `ok`.
