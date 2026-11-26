---
name: evaluate-os
description: >
  Evaluate an operating-system kernel against the whole hardening catalogue:
  collect evidence from a source tree with deterministic probes, settle by rule
  everything that needs no judgement, have independent finders point at the
  lines the probes missed and independent arbiters answer closed questions
  about the rest, write the evaluation YAML, validate it and compare it with a
  reference. Works on any kernel tree given a target architecture.
  Use when asked to evaluate, re-evaluate, score, check or compare kernel
  hardening of an OS, or to measure how reproducible an evaluation is.
argument-hint: "run <label> --arch <arch> [--tree <path>] [--baseline <path>…] [--baseline-config <file>…] | status <label> | check | diff <run> | stability <label> | bench"
---

# evaluate-os

Scores a kernel on every mechanism of the catalogue (P, D, S, A, T per
mechanism; `H(M) = P × (w_d·D + w_s·S + w_a·A + w_t·T)`). The `evalos` program
in this directory computes everything that can be computed. A model does two
things and never gives a score. As a *finder* it reads the tree and points at
lines, which the program checks. As an *arbiter* it answers closed questions
about a fixed evidence packet.

A run needs a **source tree** checked out at the commit to evaluate and the
**target**, and nothing else about the system:

- `--arch` — the architecture, one of those in `probes/profiles.yaml`;
- `--baseline` (repeatable) — in-tree paths of the evaluated board or SoC;
- `--baseline-config` (repeatable) — the configuration that defines "default":
  a `.config` or fragment, a BSD machine file such as `GENERIC`, a CMake cache
  script, a Cargo manifest, a C configuration header. It may live outside the
  tree. Without one, every option's own declared default applies.

There are no per-system profiles, hints or probes. Give the baseline
configuration whenever one exists: D is scored under it, and without it a
distribution kernel is scored as if nobody had configured it.

```bash
EVALOS="uv run --project <this skill's directory> python -m evalos"
$EVALOS doctor          # tools, catalogue snapshot; run this first
```

Run it from the directory that holds the kernel clones (`./sources/<label>`)
and, when there is one, the reference evaluations (`./evaluation`).

## Rules that are not negotiable

1. **Never score from memory.** A value comes from a rule or from the
   aggregated answers of arbiters who cite hit ids of a packet.
2. **Never write evaluation YAML by hand.** `evalos fill` writes it. Nothing in
   a reference directory (`evaluation/evaluation-*.yaml`) is edited by a run.
3. **Finders and arbiters get what the program prints and nothing else.**
   Launch each with exactly the one-line prompt `find prompts` or
   `decide prompts` gives. Do not add context, expectations, a reference
   evaluation, or anything you know about the system; do not read the packets
   to them or summarise for them.
4. **Finders and arbiters are Claude Sonnet at effort high.** Each is started
   with `model: "sonnet"` and `effort: "high"`. A different model is a
   different measurement; do not substitute one.
5. **Numbers come from the program.** Report what `score`, `diff`,
   `decide reconcile` and `stability` print; do not recompute or round them.

## Commands

`$ARGUMENTS` selects one of:

| Request | What to do |
|---|---|
| `run <label> --arch <arch> …` | The pipeline below, start to finish |
| `status <label>` | `$EVALOS find status <label> --run <id>` and `$EVALOS decide status <label> --run <id>`; report what is pending |
| `check [label…]` | `$EVALOS check [label…]` on the reference directory; `--strict` with clones |
| `diff <run> [label…]` | `$EVALOS diff runs/<run> [label…] --cells` |
| `score [label…]` | `$EVALOS score [label…]` |
| `stability <label>` | Read `references/adjudication.md`, "Measuring stability" |
| `bench` | Read `references/bench.md` |

## Pipeline for `run`

Pick a run id (`<label>-<date>` or what the user gave). Each step is one
command; stop and report if one fails.

1. **Tree** — the checkout must be clean and at the commit to evaluate. For a
   system in the catalogue's registry, `$EVALOS clone <label> | sh` creates it
   under `sources/<label>`; any other tree is passed with `--tree`.
2. **Collect** — `$EVALOS collect <label> --run <id> --arch <arch>
   [--baseline <path>]… [--baseline-config <file>]… [--tree <path>]`. Runs
   every probe, derives history, settles by rule what needs no judgement, looks
   up how each option it finds is set in the baseline, and writes packets under
   `runs/<id>/packets/<label>/`: one per surface fact, one per mechanism, and a
   default-state packet (`D-…`) for each mechanism that goes to the vote. No
   model is involved; the same inputs give the same bytes.
3. **Finders** — read `references/finders.md` and follow it: two independent
   finder subagents, launched from `$EVALOS find prompts`, read the tree for
   every mechanism the search matched anything for and point at lines.
   `$EVALOS find apply <label> --run <id>` then collects the run again with
   their checked lines as fixed hits. Tell the user the estimated cost first:
   this step is about half of a run.
4. **Votes** — read `references/adjudication.md` and follow it: three
   independent votes, each a set of arbiter subagents launched from
   `$EVALOS decide prompts`, first on presence, then on the default state of
   what the presence votes leave possible. `$EVALOS decide status <label>
   --run <id>` must show nothing pending before moving on.
5. **Reconcile** — `$EVALOS decide reconcile <label> --run <id>` settles every
   fact and mechanism, prints agreement between the votes and writes
   `runs/<id>/agreement-<label>.json`. Exit status 2 means votes are missing.
6. **Second look** — `$EVALOS find second <label> --run <id>` names the
   mechanisms the finders read and the run settled as absent. One more finder
   reads those (`references/finders.md`). After `find apply`, vote on the
   packets `decide status` shows pending and reconcile again.
7. **Fill** — `$EVALOS fill <label> --run <id>` writes
   `runs/<id>/evaluation-<label>.yaml`.
8. **Check** — `$EVALOS check <label> --dir runs/<id> --strict`. A violation
   is a defect of the run, not something to edit away in the YAML.
9. **Score and compare** — `$EVALOS score <label> --dir runs/<id>`, and when a
   reference exists `$EVALOS diff runs/<id> <label> --cells`.

Steps 3 and 6 can be left out when the user asks for a cheaper run: the votes
then judge the search hits alone. Such a run finds fewer mechanisms, and on
the large kernels measured two such runs differed more from each other; say so
in the report.

Arbiters cannot ask for more searching. Evidence beyond the probes comes from
the finders, before the votes and once after them. What a packet still failed
to show comes back as `gaps` in the agreement file and is a request to improve
`probes/generic.yaml` for every system, outside any run.

## What to report

- What was settled by rule (the counts `collect` prints) and how many packets
  went to the votes.
- How many mechanisms the finders read, for how many they pointed at lines,
  and what the second look added.
- Agreement between the votes and the packets that were not unanimous.
- `H_total` and category averages from `score`.
- Gap reports, grouped by mechanism.
- With a reference: the `diff` table and the disagreeing cells. Call this
  *agreement with the reference*, not accuracy — the reference is a careful
  evaluation, not ground truth, and a model may have seen it published.
- Subagent token totals, finders and arbiters apart.

Promoting a run into a reference directory is a separate, explicit request
from the user and is never part of `run`.

## When something is off

- `collect` refuses a tree with local changes, a baseline path that is not in
  the tree, a baseline configuration it cannot find, and an architecture
  `probes/profiles.yaml` does not describe. Add
  the architecture there (its name vocabulary and hardware) rather than
  borrowing another one.
- `decide submit` rejects an answer that does not fit its packet, and
  `find submit` a line the tree does not bear out; the subagent fixes it.
  Never edit a stored answer.
- `find apply` refuses while finder batches are pending, and `find second`
  while votes are missing.
- A mechanism the run calls absent although the tree has it was missed by the
  probes and by the finders. Record it; do not work around it in the run.
- The catalogue snapshot (`catalog/`) is generated from the research repository
  with `$EVALOS catalog sync --from <repo>`; do not edit it.
