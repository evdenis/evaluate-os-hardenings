# One generic target and repeatable runs — 2026-11-12

The skill now evaluates any kernel tree from a source checkout and a target
architecture, with nothing in it specific to one operating system, and two
independent runs of three Sonnet votes give identical scores on three of the
four kernels measured, including one that was never used for tuning. On the
fourth, one borderline mechanism still flips. What that cost: agreement with
the hand-written reference evaluations is 80–86% on presence, and the
runs find fewer mechanisms present than the references do.

Arbiters were Claude Sonnet at effort high throughout. Raw data is in `data/`.

## Stability

Six independent votes were collected per kernel. A *run* settles its cells
from three of them; the table compares every pair of disjoint three-vote
groups (10 pairs) as two runs of the same evidence. The bar set for this work
was at least 98% of score cells identical and `H_total` within 0.02.

| Kernel | Identical cells, worst pair | Mean | Largest `H_total` difference | Bar |
|---|---|---|---|---|
| Tock | 100% | 100% | 0.00 | met |
| Zephyr | 100% | 100% | 0.00 | met |
| seL4 | 94.4% | 97.8% | 0.02 | not met |
| Redox (never used for tuning) | 100% | 100% | 0.00 | met |

seL4 misses on one packet: four of six votes find C5e.3 (resource quotas)
present, so a three-vote run lands on either side, and one presence flip is six
cells. Nothing else differs.

Runs of a single vote are not stable enough: worst pair 94.4–96.3% identical
and `H_total` differing by up to 0.06. Three votes are what the skill uses.

Two `collect` runs over the same tree write byte-identical packets, and the
evaluation text is assembled from settled cells only, so equal cells give equal
YAML bytes.

## How it got there

| Round | Change | Tock | seL4 | Zephyr |
|---|---|---|---|---|
| Step 1 | Free scoring from packets, one vote per run (Tock only) | 80.2% / 0.05 | — | — |
| 1 | Closed questions; status, A and T by rule; three votes | 95.1% / 0.00 | 97.3% / 0.03 | 80.2% / 0.13 |
| 2 | A definition per mechanism; S nominal; a "no" surface fact decides N/A | 91.6% / 0.04 | 100% / 0.00 | 95.9% / 0.03 |
| 3 | Ten definitions widened to the framework's reading | 97.5% / 0.05 | 94.4% / 0.02 | 98.9% / 0.01 |
| 3 + filter | A cited switch counts only from an option probe or a build file | 100% / 0.00 | 94.4% / 0.02 | 100% / 0.00 |

Cells are worst-pair identical share and largest `H_total` difference.

What each change removed:

- **Rules instead of votes.** Cross-references, N/A, absence where nothing in
  the evaluated target matches, A and both T values need no model. On Tock 58
  of 77 mechanisms are settled before any vote (seL4 60, Redox 56, Zephyr 36).
- **Surface facts.** Whether a surface exists (loadable code, a kernel heap, an
  in-kernel VM, …) is decided once per run. All votes on facts were unanimous
  in every round, where N/A-versus-absent had been the main presence dispute.
- **Definitions.** A packet used to carry only the mechanism's name, and votes
  split on what the name meant. With a definition, non-unanimous packets went
  from 8, 4 and 11 in round 1 to 4, 0 and 4 in round 2.
- **Nominal strength.** Arbiters' strength answers agreed with the references
  on 18 of 36 cells; the constant 2 agreed on 23, and their answers caused most
  score differences between runs. S is now the catalogue's nominal value.
- **Switch filter.** Votes disagreed on whether an ordinary source line was a
  "switch". Counting only option-probe hits and build files removed every
  remaining D difference and changed agreement by two cells in 37. This rule
  was derived from the round-3 votes of the three development kernels; Redox is
  its only out-of-sample check so far.

## Agreement with the references

Agreement, not accuracy: the references are careful hand evaluations and a
model may have seen them published.

| Kernel | Presence (kappa) | D | S | A | T_age | T_maintained | `H_total` run / reference |
|---|---|---|---|---|---|---|---|
| Tock | 85.7% (0.78) | 81.2% | 81.2% | 93.8% | 100% | 56.2% | 0.90 / 1.33 |
| seL4 | 84.4% (0.73) | 100% | 20.0% | 100% | 100% | 60.0% | 0.35 / 0.80 |
| Zephyr | 84.4% (0.77) | 50.0% | 75.0% | 60.0% | 85.0% | 75.0% | 0.66 / 0.99 |
| Redox | 80.5% (0.69) | 78.6% | 64.3% | 92.9% | 71.4% | 78.6% | 0.49 / 1.02 |

Ordinal columns cover only mechanisms both sides call present (5 to 20 rows).

- **The runs under-report.** Every presence disagreement on Redox, and most
  elsewhere, is a mechanism the reference credits and the run does not: 15 of
  77 on Redox. The references credit design-level properties
  (driver isolation by architecture, type-safe lists, capability-gated
  introspection) that no search pattern finds, and arbiters can no longer ask
  for more searching inside a run. This is the cost of that decision, and the
  reason `H_total` is 0.33 to 0.53 below the references.
- **S is a constant.** It matches where the reference says 2. seL4's references
  are mostly 3 on the strength of its proofs, which a source search cannot see.
- **D depends on a baseline the run was not given.** Zephyr's reference scores
  D under a hardened configuration described in prose.
- **T_maintained** from probe-found files agrees 56–79%, as before.

The earlier iteration's Tock run reached 83.1% presence and `H_total` 1.14 with
free source reading and in-run probe requests, at about 1.7 M tokens for one
run that could not be repeated.

## Generality

- `probes/profiles.yaml` has no per-system entry. An architecture table and one
  path vocabulary classify every hit as core, periphery, platform or
  other-arch. Against all 15 references the hardware N/A rule predicts 181 of
  261 N/A cells with none false (the hand-written profiles: 156 right, 36
  false); the remaining 80 belong to surface facts.
- Retrieval Success@10 with the generic profile is 62.9 pooled over six kernels
  against 63.8 with the hand-written profiles. NetBSD gains 2.7 points, Linux
  loses 5.2 (three rows), the others are unchanged.
- Packets carry no reference score, taxonomy note or reference header.
- A tree outside the catalogue's registry runs with `--tree` and `--arch`
  alone, and an architecture the table does not describe is refused.

## Cost

About 17.5 M Sonnet tokens over 176 arbiter tasks.

| Stage | Arbiter tasks | Tokens |
|---|---|---|
| Step 1, Tock, 3 votes | 24 | 1.7 M |
| Round 1, three kernels, 6 votes | 84 | 7.5 M |
| Round 2, three kernels, 6 votes | 24 | 3.7 M |
| Round 3, changed packets only | 24 + 14 | 2.8 M + 1.1 M |
| Redox, 6 votes | 6 | 0.7 M |

The 14 extra round-3 tasks repeated work after an interruption. Cost follows
the number of arbiters far more than the size of what they read, which is why
batches grew from 12 to 30 packets. At the final settings a three-vote run of
a kernel of this size is three arbiters and about 0.35 M tokens.

## Not done

- Linux, NetBSD and Fuchsia were not run through votes, and FreeBSD and NuttX
  were not cloned. At roughly 2–4 M tokens per large kernel for six votes this
  did not fit the estimate given for this work. The Linux retrieval loss and
  FreeBSD-style `sys/<arch>` layouts are therefore untested end to end.
- The config-file side of `--baseline` (looking up an option's value in the
  evaluated configuration) is not implemented; baseline paths only mark the
  evaluated board's directories as in target.
- Per-probe anchor tags and the lint rule on single-kernel identifiers from the
  plan were not added.
