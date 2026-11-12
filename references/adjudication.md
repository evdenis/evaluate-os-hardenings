# Votes

Rules settle what they can: cross-references, "not applicable" from the target
architecture, "absent" where nothing in the evaluated target matches, the
mechanisms a memory-safe kernel language provides, architectural depth and
maturity. What is left is put to arbiters as closed questions:

- for a **surface fact** (`F-…`): does the surface exist — yes or no;
- for a **mechanism**: does something in the evaluated target meet the
  catalogue's definition of it, and if so, is there a switch and is it on in
  the baseline.

D is computed from those answers by a fixed table. S is the catalogue's nominal
strength of the mechanism class: it is not judged per implementation, because
measured against reference evaluations the arbiters' strength answers did no
better than that constant and were the largest source of disagreement between
runs. Nobody assigns a score.

A **vote** is one independent pass over every pending packet. Votes are named
`v1`, `v2`, … A run uses three. Within a vote the packets are split into fixed
batches; one arbiter subagent answers one batch.

## Orchestrator

You launch arbiters and wait. You do not write, extend or explain their task.

1. `$EVALOS decide prompts <label> --run <id> --out runs/<id>/prompts.json`
   writes the launch list: for every vote and batch, one `prompt` line. Batches
   are the same for every vote and do not depend on what has been answered.
2. Start one subagent per entry, all in the same message, each with
   - `model: "sonnet"`, `effort: "high"`,
   - the entry's `prompt` as the whole prompt, unchanged.
   The prompt tells the arbiter to run a command; that command prints its task
   (which instruction file to read, which packets, where to write answers, how
   to submit). Everything the arbiter needs comes from there.
3. When they have all returned, `$EVALOS decide status <label> --run <id>`.
   Anything still pending means an arbiter stopped early: run step 1 again (it
   lists only what is pending) and launch those entries.
4. `$EVALOS decide reconcile <label> --run <id>`.

Never tell an arbiter what another answered, what the rules proposed beyond
what its packet says, or what you expect. Never launch two votes in one
subagent. If the user asks for a cold repeat, use a new run id; do not delete
answers.

The arbiters' instructions are `references/arbiter-brief.md`. Change the
questions there and the tables in `evalos/rules.py` together, and measure
stability again afterwards.

## How votes are combined

- **Fact** — the surface is absent only if every vote says `no`.
- **Presence** — the majority. An even split falls back on the rule's proposal.
- **D** — the median of the values the present-votes' answers give (the lower
  one of two). A cited switch counts only when the hit comes from an option
  probe or lies in a build or configuration file; a switch cited in ordinary
  source is read as "no switch". Arbiters disagree about those, and they were
  every remaining difference in D between runs.
- **S** — the catalogue's nominal value. **A** — from D. **T** — from history.
- **N/A** — a mechanism is not applicable when its surface fact is `no`,
  whatever was voted on it.

No arbiter sees another's answer, and there is no tie-breaker.

`decide reconcile` prints, per cell, pairwise agreement with Cohen's kappa and
the share of packets on which the votes were unanimous, and lists the packets
that were not in `agreement-<label>.json` (`split`), together with what the
arbiters reported missing from their packets (`gaps`).

## Measuring stability

To measure how much two independent runs of the same tree differ, collect six
votes instead of three (`decide prompts … --votes 6`), then:

```bash
$EVALOS stability <label> --run <id> --votes 3 --pool 6
```

This aggregates every pair of disjoint three-vote groups as if each were a run
of its own and compares them: share of identical score cells, the difference
in `H_total`, and the cells that differ. The evidence is the same for both
groups, so every difference is the arbiters'. `--votes 1` gives the figure for
runs of a single vote.

The bar this skill is held to: between two runs, at least 98% of score cells
identical and `H_total` within 0.02. A cell that keeps differing is fixed by
making its question more closed or by moving it to a rule — not by adding
votes until it averages out.
