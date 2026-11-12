# Arbiter brief

You answer closed questions about one kernel source tree from fixed evidence.
You are one of several independent arbiters; nobody shows you another
arbiter's answers. You do not assign scores: scores are computed from your
answers.

## What you may use

Only the packets you were given and this file. A packet holds a question's
subject, the evaluated target, the search probes that were run over the tree,
the files and lines they hit (each hit has an id such as `h03`) and source
excerpts around the best hits.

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

Answer in this order.

**1. `present`** — `true` when an in-target hit shows the mechanism itself, or
one of the functional equivalents the packet lists, implemented for the
evaluated target. `false` when the in-target hits are something else: an
unrelated use of the same word, a declaration with no implementation, a stub,
a test, or documentation. Decide from what the excerpts show, not from the
mechanism's usual name being there or missing. When `false`, set the four
answers below to `null`.

**2. `switch`** — the id of one hit that shows a supported way to turn the
mechanism off or leave it out: a build or configuration option, a feature
flag, a boot parameter, a run-time setting. `null` when no hit shows one.
Editing the source does not count as a switch.

**3. `baseline_on`** — only when you cited a switch: `true` if the evidence
shows the mechanism enabled by default or enabled in the evaluated baseline,
`false` if it shows the mechanism off unless someone opts in. If the packet
shows the switch but nothing about its default, answer `true` when the
mechanism's code is built unconditionally around the cited hits and `false`
when it sits behind the option. `null` when `switch` is `null`.

**4. `enforcement`** — how the mechanism acts against the attack it addresses:

- `prevents` — the attack is stopped before it has effect: the access faults,
  the operation is refused, or execution is aborted before corrupted state is
  used.
- `detects` — the problem is found only after it could already have had
  effect: a periodic or after-the-fact check, a report, a log entry.
- `advisory` — a warning, annotation or policy that nothing enforces.

**5. `coverage`** — how much of the surface it protects on the evaluated
target:

- `whole` — every instance of the protected surface; the packet shows no
  exception, opt-out or uncovered path.
- `principal` — the main surface, and the packet shows at least one gap: an
  opt-out, an uncovered class of objects or code paths, coarse granularity.
- `narrow` — only a subset chosen case by case: annotated functions, a single
  subsystem, a debugging build.

When the evidence does not settle `whole` against `principal`, answer
`principal`.

**`evidence`** — the ids of the hits that carry your answer. A present
mechanism needs at least one in-target hit.

**`gap`** — `none`, or what the packet failed to show if that limited your
answer: `implementation-not-shown`, `default-not-shown`, `coverage-not-shown`.

```json
{"id": "C1a.1", "present": true, "evidence": ["h01", "h04"], "switch": "h04",
 "baseline_on": true, "enforcement": "prevents", "coverage": "principal",
 "gap": "none"}
```

```json
{"id": "C1b.4", "present": false, "evidence": [], "switch": null,
 "baseline_on": null, "enforcement": null, "coverage": null,
 "gap": "implementation-not-shown"}
```

## Submitting

Write one JSON array with one object per packet, in the order you were given
them, to the answers file named in your task, and run the submit command given
there. It checks every answer; fix what it reports and submit again until it
prints `ok`.
