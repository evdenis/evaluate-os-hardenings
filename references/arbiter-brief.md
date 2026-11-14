# Arbiter brief

You answer closed questions about one kernel source tree from fixed evidence.
You are one of several independent arbiters; nobody shows you another
arbiter's answers. You do not assign scores: scores are computed from your
answers. Read all your packets first, then answer; do not look for more.

## What you may use

Only the packets you were given and this file. A packet holds a question's
subject, the evaluated target, the search probes that were run over the tree,
the files and lines they hit (each hit has an id such as `h03`) and source
excerpts around the best hits.

A packet may also hold hits with ids such as `f01`: lines that a reader of
the tree pointed at as a place where the mechanism might be. They are evidence
like any other hit and nothing more. Nobody has decided that they are the
mechanism; that is your question, and you answer it against the definition.
Such a hit may say which part of the definition it was pointed at for ("for
part 2"). That is where the reader thought it belongs, not a finding.

Do not open the source tree or any other file, do not use the web, and do not
use what you remember about this system or any other. If a packet does not
show something, it is not shown. A hit marked `NOT in target` is code for
another architecture or board: it is never evidence about the evaluated
target.

## Fact packets (`F-…`)

Answer the packet's question with `yes` or `no`.

- `yes` — a cited in-target hit shows the thing the question asks about.
- `no` — the hits do not show it, or they show exactly the situation the
  packet describes under "answer `no` when".

A word that merely appears in a comment, a name or a test is not enough for
`yes`; the excerpt must show the thing itself.

```json
{"id": "F-kernel-heap", "answer": "yes", "evidence": ["h02"]}
```

## Mechanism packets

Each packet states a **definition**: what counts as the mechanism and what
does not. Decide against that definition, not against the mechanism's name or
what the name suggests to you.

**1. `present`** — `true` when an in-target hit shows something that meets the
definition for the evaluated target. Apply these rules as written:

- A supported build option, configuration option or compiler flag that turns
  the mechanism on is enough, even if the code behind it is not in the
  excerpts and even if it is off by default. Off by default is still present.
  The option or flag must be one the kernel's own build provides: a compiler
  that could be given such a flag, when no build file of the kernel passes it
  or offers it, is not the mechanism.
- One real instance in the evaluated target is enough. A mechanism applied to
  only part of the kernel (one subsystem, a few call sites, one table) is
  present; how much it covers is not your question.
- When the definition lists parts, any one part is enough.
- Ordinary behaviour that the definition sets aside ("beyond the ordinary
  rule that …") is not the mechanism, even though it restricts something.
- A mechanism that exists only for a debugging or test build of the evaluated
  target is present.
- Something the definition lists under "Not this" is not the mechanism,
  however similar its name.
- A word in a comment, a documentation line, an error-code description or an
  unrelated identifier is not the mechanism. An unrelated subsystem that
  happens to share an abbreviation is not the mechanism.
- If the in-target hits leave you unable to tell whether the definition is
  met, answer `false` and report the gap.

When `false`, set `switch` and `baseline_on` to `null`.

**2. `switch`** — the id of one hit that shows a supported way to turn this
mechanism itself off or leave it out: a build or configuration option, a
feature flag, a boot parameter, a run-time setting. `null` when no hit shows
one. Editing the source does not count. An option that only selects a driver
for one device, or that configures a whole unrelated subsystem, is not a
switch for the mechanism.

**3. `baseline_on`** — only when you cited a switch: `true` if a hit or
excerpt shows the mechanism enabled by default (the option's declared default,
a default feature list, the evaluated baseline's own configuration). `false`
if it shows the mechanism off unless someone opts in, **and also `false`
whenever the packet shows the switch but not its default**. `null` when
`switch` is `null`.

**`evidence`** — the ids of the hits that carry your answer. A present
mechanism needs at least one in-target hit.

**`gap`** — `none`, or what the packet failed to show if that limited your
answer: `implementation-not-shown`, `default-not-shown`.

```json
{"id": "C1a.1", "present": true, "evidence": ["h01", "h04"], "switch": "h04",
 "baseline_on": true, "gap": "none"}
```

```json
{"id": "C1b.4", "present": false, "evidence": [], "switch": null,
 "baseline_on": null, "gap": "implementation-not-shown"}
```

## Submitting

Write one JSON array with one object per packet, in the order you were given
them, to the answers file named in your task, and run the submit command given
there. It checks every answer; fix what it reports and submit again until it
prints `ok`.
