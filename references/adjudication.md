# Votes

Rules settle what they can: cross-references, "not applicable" from the target
architecture, "absent" where nothing in the evaluated target matches, the
mechanisms a memory-safe kernel language provides, strength, architectural
depth and maturity. What is left is put to arbiters as closed questions on
three kinds of packet:

- a **surface fact** (`F-…`): does the surface exist — yes or no;
- a **mechanism**: does something in the evaluated target meet the catalogue's
  definition of it;
- a **default state** (`D-…`), for a mechanism that may be present: which of
  the build options and run-time settings the program found controls it, and
  is the mechanism on given the state shown.

A packet carries the search hits and, when the run used finders
(`references/finders.md`), the lines they pointed at, marked `found`. An
arbiter judges both alike.

Nobody assigns a score. D is computed from the default-state answers by a
fixed table; the state of every option in the evaluated baseline is looked up
by the program, not judged. S is the catalogue's nominal strength of the
mechanism class. (A mechanism packet still asks two questions about switches
from an earlier protocol; they are answered and stored but not scored. They
stay until presence is next re-voted, because changing the instructions
invalidates every stored presence vote.)

A **vote** is one independent pass over every pending packet. Votes are named
`v1`, `v2`, … A run uses three. Within a vote the packets are split into fixed
batches; one arbiter subagent answers one batch. Presence packets (facts and
mechanisms) and default-state packets are never in the same batch: they have
different instructions.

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
   Anything still pending means an arbiter stopped early, or that presence
   votes have just made default-state packets worth asking about: run step 1
   again (it lists only what is pending) and launch those entries. A
   default-state packet stops being pending once presence votes are on file
   and none of them finds the mechanism, so voting presence first and default
   state second asks about roughly half as many packets as doing both at once.
4. `$EVALOS decide reconcile <label> --run <id>`.

Never tell an arbiter what another answered, what the rules proposed beyond
what its packet says, or what you expect. Never launch two votes in one
subagent. If the user asks for a cold repeat, use a new run id; do not delete
answers.

The arbiters' instructions are `references/arbiter-brief.md` (facts and
mechanisms) and `references/arbiter-brief-default.md` (default state). An
answer is tied to the instructions it was given under: change either file and
every stored answer of that kind is void. Change the questions and the tables
in `evalos/rules.py` together, and measure stability again afterwards.

## How votes are combined

- **Fact** — the surface is absent only if every vote says `no`.
- **Presence** — the majority. An even split falls back on the rule's proposal.
- **D** — per vote: 3 if no switch controls it; otherwise 2 if it is active
  in the baseline and 1 if not. Then the median over the votes (the lower one
  of two). The line that includes a whole subsystem in the kernel (a
  pseudo-device, a file system) is listed like any other option and is the
  switch of a mechanism that exists only inside that subsystem. Two ceilings from the rubric are catalogue fields (`default_cap` in
  `probes/generic.yaml`): a hardware-gated mechanism and a per-process
  facility score at most 2.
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
