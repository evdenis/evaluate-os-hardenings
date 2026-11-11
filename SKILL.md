---
name: evaluate-os
description: >
  Evaluate an operating-system kernel against the whole hardening catalogue:
  collect evidence from the pinned source tree with deterministic probes, have
  two independent arbiters score what no rule can settle, write the evaluation
  YAML, validate it and compare it with a reference. Use when asked to evaluate,
  re-evaluate, score, check or compare kernel hardening of an OS, to onboard a
  new OS, or to benchmark the evaluation pipeline itself.
argument-hint: "run <os> [--blind] | status <os> | check | diff <run> | bench | new-os <id>"
---

# evaluate-os

Scores a kernel on every mechanism of the catalogue (P, D, S, A, T per
mechanism; `H(M) = P × (w_d·D + w_s·S + w_a·A + w_t·T)`). Everything that can
be computed is computed by the `evalos` program in this directory; a model is
asked only for the cells no rule can settle, and only from a fixed evidence
packet.

Run the program from the directory that holds the kernel clones (`./sources`)
and, when there is one, the reference evaluations (`./evaluation`):

```bash
EVALOS="uv run --project <this skill's directory> python -m evalos"
$EVALOS doctor          # tools, catalogue snapshot; run this first
```

## Rules that are not negotiable

1. **Never score from memory.** A value comes from a rule or from an arbiter
   decision that cites hit ids of a packet. What you remember about a kernel is
   not evidence.
2. **Never write evaluation YAML by hand.** `evalos fill` writes it. Nothing in
   a reference directory (`evaluation/evaluation-*.yaml`) is edited by a run.
3. **Blind means blind.** In a `--blind` run nobody — you or an arbiter — reads
   the target's reference evaluation, the taxonomy's `os_hints`, gap-analysis
   documents, or `probes/os/<os>.yaml`. The point of the run is to be compared
   with that reference.
4. **Numbers come from the program.** Report what `evalos score`, `diff` and
   `decide reconcile` print; do not recompute or round them yourself.

## Commands

`$ARGUMENTS` selects one of:

| Request | What to do |
|---|---|
| `run <os> [--blind]` | The pipeline below, start to finish |
| `status <os>` | `$EVALOS decide status <os> --run <id>` and report what is pending |
| `check [os…]` | `$EVALOS check [os…]` on the reference directory; `--strict` with clones |
| `diff <run> [os…]` | `$EVALOS diff runs/<run> [os…] --cells` |
| `score [os…]` | `$EVALOS score [os…]` |
| `bench` | Read `references/bench.md` |
| `new-os <id>` | Read `references/new-os.md` |

## Pipeline for `run <os>`

Pick a run id (`<os>-<date>` or what the user gave). Each step is one command;
stop and report if one fails.

Adjudication is the expensive part: the first measured run (77 mechanisms, one
evidence round) used about 1.7 million subagent tokens. Say so before starting
unless the user has already asked for a full run, and offer `--mechanism` on
`collect` to evaluate a subset.

1. **Clone** — only if `sources/<os>` is missing: `$EVALOS clone <os> | sh`.
   The checkout is pinned to the catalogue's `evaluated_ref`; never move it.
2. **Collect** — `$EVALOS collect <os> --run <id> [--blind]`. Runs every probe,
   derives history (T) and proposals, writes one packet per mechanism under
   `runs/<id>/packets/<os>/` and prints how many need adjudication. No model is
   involved; a second run over the same inputs writes the same bytes.
3. **Adjudicate** — read `references/adjudication.md` and follow it: two
   independent arbiter subagents (`A`, `B`) decide the pending mechanisms from
   the packets, a third (`C`) settles disagreements.
   `$EVALOS decide status <os> --run <id>` lists what is pending for whom;
   `$EVALOS decide validate <os> --run <id>` must pass before moving on.
4. **More evidence, at most twice** — if decisions carry `requested_probes`:
   `$EVALOS decide requests <os> --run <id>`, then repeat steps 2–3. Only the
   packets whose evidence changed need new decisions; the rest are reused.
5. **Reconcile** — `$EVALOS decide reconcile <os> --run <id>` settles every
   mechanism, prints Cohen's kappa between A and B per dimension and writes
   `runs/<id>/agreement-<os>.json`. Exit status 2 means something is unresolved.
6. **Fill** — `$EVALOS fill <os> --run <id>` writes
   `runs/<id>/evaluation-<os>.yaml`.
7. **Check** — `$EVALOS check <os> --dir runs/<id> --strict`. Every violation
   is a defect of the run, not something to edit away in the YAML: fix the
   decision (or the probe) and go back to the step that produced it.
8. **Score and compare** — `$EVALOS score <os> --dir runs/<id>`, and when a
   reference exists `$EVALOS diff runs/<id> <os> --cells`.

## What to report

- Presence counts by rule, and how many mechanisms went to adjudication.
- Agreement between the arbiters (the kappa lines), conflicts and how the
  third arbiter settled them, anything flagged `needs_human`.
- `H_total` and category averages from `score`.
- Evidence rounds used and the subagent token totals.
- With a reference: the `diff` table and the disagreeing cells. Call this
  *agreement with the reference*, not accuracy — the reference is a careful
  evaluation, not ground truth, and a model may have seen it published.
- Anything the gates caught, including defects found in the reference itself.

Promoting a run into a reference directory is a separate, explicit request
from the user and is never part of `run`.

## When something is off

- `collect` refuses a clone that is not at the pinned ref or has local changes:
  re-clone, do not "fix" the checkout.
- A partial clone (Fuchsia) has history without file contents; history falls
  back to exact-rename tracking and says so in the packet.
- A probe that finds nothing for a mechanism the arbiters believe is present is
  a gap in `probes/generic.yaml`; record the requested pattern in the report so
  it can be added to the catalogue.
- The catalogue snapshot (`catalog/`) is generated from the research repository
  with `$EVALOS catalog sync --from <repo>`; do not edit it.
