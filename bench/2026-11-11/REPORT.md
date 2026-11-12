# Benchmark, 2026-11-11

First measurements of the pipeline against the reference evaluations of the
os-hardening-evaluation-research repository (catalogue: 77 mechanisms; review
date 2026-07-21). Summaries of every number below are under `data/`; the raw
per-row JSON stayed in the research checkout's `runs/bench/` (gitignored).

Six kernels were cloned at their pinned refs: Linux 7.1.4, NetBSD 11, Fuchsia
F30 (Zircon, sparse partial clone), Zephyr 4.4.1, Tock 2.2, seL4 15.0.0. All
six are in the audited "paper" cohort.

Two caveats apply throughout. Reference evaluations are not ground truth, so
everything here is *agreement with the reference*. And the machine was shared
with unrelated CPU and GPU jobs during the runs, so wall-clock figures are
upper bounds, not clean timings.

## 1. What rules alone are worth

**No-evidence baseline** (`evalos baseline`): predict each cell of a system as
the most common value among the other systems' references. Pooled over all 15
systems:

| Cell | From all other systems | From same-hardware-class peers |
|---|---|---|
| presence (present / absent / N/A) | 65.1% | 76.3% |
| D | 50.7% | 55.2% |
| S | 49.0% | 58.9% |
| A | 73.4% | 71.3% |
| T_age | 88.8% | 85.6% |
| T_maintained | 59.9% | 44.3% |

Per system the same-class presence baseline ranges from 64% (Linux) to 86%
(Zephyr). Any evaluator has to be read against these.

**Rule-proposed presence** (probe hits → present / absent / N/A, no model)
agrees with the reference on 68.2% of 462 rows (kappa 0.50) — below the
same-class baseline. The errors are structural, not noise: 57 rows where the
tree contains the mechanism but the reference scores the evaluated target as
lacking it, 37 where the reference accepts a functional equivalent no lexical
probe names, 30 where the reference says "not applicable" for reasons hardware
alone does not decide. Consequence: no presence call is settled by rule
except catalogue cross-references; every other one goes to the arbiters.

**History rules** (`evalos bench-history`, 213 reference rows marked present,
computed from the files each row cites):

| Rule | Agreement |
|---|---|
| T_age from the oldest cited file | 89.7% |
| reference T_age inside the computed [newest, oldest] interval | 94.8% |
| T_age from the reference's own cited commits | 93.6% |
| T_maintained, window = 18 months before the pinned commit's date | 79.8% |
| T_maintained, upstream branch, window ending at the review date | 78.9% |
| T_maintained, pinned ancestors, window ending at the review date | 70.4% |

The last anchor is wrong by construction for a release that predates the
window (0% on Tock). The first is the default: it agrees best and depends only
on the pinned ref. What remains is scope — which files are the mechanism's own
— and that is judgement.

## 2. Retrieval: probes against index backends

Success@10: share of reference rows marked present for which a reference
`source_files` entry is among the top ten files returned. "All / non-hub":
non-hub leaves out files cited by more than two mechanisms of that system.

| Arm | Tock | seL4 | Zephyr | Fuchsia | NetBSD | Linux |
|---|---|---|---|---|---|---|
| `name` — control, path words | 15 / 6 | 13 / 11 | 16 / 11 | 18 / 16 | 16 / 7 | 17 / 16 |
| `generic` — curated probes | 46 / 44 | 40 / 33 | 56 / 44 | 58 / 52 | 60 / 46 | 90 / 77 |
| `loo` — + terms mined from other systems | 54 / 56 | 47 / 33 | 56 / 41 | 53 / 46 | 68 / 50 | 90 / 77 |
| `own` — + own reference (upper bound) | 96 / 88 | 100 / 89 | 91 / 89 | 89 / 84 | 100 / 89 | 97 / 95 |
| `fts` — SQLite BM25, query = name | 35 / 19 | 47 / 44 | 31 / 26 | 47 / 36 | 14 / 4 | 41 / 29 |
| `ccc` — cocoindex-code embeddings | 31 / 19 | 27 / 22 | 22 / 19 | 56 / 41 | 22 / 14 | not completed |
| `cbm` — codebase-memory-mcp BM25 graph | 58 / 25 | 40 / 44 | 9 / 7 | 36 / 21 | 27 / 14 | 38 / 23 |
| `graphify` — code graph traversal | 50 / 31 | — | — | — | — | — |

Pooled over the six systems (213 rows) the probe arms reach Success@10 of 16.4
(`name`), 63.8 (`generic`), 65.7 (`loo`) and 94.8 (`own`); Recall@20 is 46.8
for `generic`.

Index cost on the three largest trees, and how often an index finds a
reference file where the generic probes find none ("rescue"):

| Backend | Build, Zephyr / NetBSD / Linux | Index size | Query p95 | Rescue on Zephyr + Fuchsia + NetBSD |
|---|---|---|---|---|
| ripgrep probes (181 probes) | no index; 41 s / 112 s / 96 s for the whole catalogue | — | — | — |
| SQLite FTS5 | 8 s / 17 s / 74 s | 0.2 / 0.4 / 1.9 GB | ≤ 0.22 s | 8 of 48 rows (17%) |
| cocoindex-code | 305 s / 600 s / stopped at 36 min | 1.4 / 2.8 GB / 7.6 GB and growing | ≤ 0.5 s | 9 of 48 (19%) |
| codebase-memory-mcp | 28 s / 46 s / 331 s | 2.3 / 5.5 / 27.9 GB | 1.7 / 2.9 / 10.9 s | 7 of 48 (15%) |

Findings:

- **No index backend beats the probe catalogue on any large tree**, and none
  reaches the 30% rescue rate that would justify it as a fallback. On Linux,
  where probes already find a reference file for 90% of rows, there is little
  left to rescue. The decision rule in `references/bench.md` therefore leaves
  the pipeline on probes alone.
- **On the two small kernels the picture is closer**, as expected: graph and
  BM25 arms match or beat the generic probes on all files (codebase-memory-mcp
  58% and graphify 50% on Tock, against 46%), but only by returning the hub
  files many rows cite; on non-hub files the probes lead (44% against 25–31%).
- **The index arms were given only the mechanism's name as the query.** That is
  the fair zero-curation comparison; an index queried with curated text per
  mechanism might do better, at the same curation cost the probes already pay.
- **Mined terms transfer modestly**: +2 points pooled, +8 on Tock and NetBSD,
  −4 on Fuchsia. Curated generic probes carry most of the retrieval.
- **Determinism**: probe rankings were byte-identical across runs (same
  digests). graphify was identical across two rebuilds with
  `PYTHONHASHSEED=0`. SocratiCode returned a different result for one of five
  immediately repeated queries in one run and three of five in a second run
  over a fresh index; raged for one of three.

Notes on the four tools named in the request. SocratiCode and raged were each
run twice; the first attempts with their own container setup failed for
reasons that belong to the test host, not to the tools (kernel module
autoloading disabled, no iptables DNAT target, a firewall dropping forwarded
traffic, a kernel without `CONFIG_NF_CONNTRACK_MARK`).

| Tool | Outcome |
|---|---|
| cocoindex-code 0.2.43 | Runs locally with a CLI and JSON output. Writes its index into the indexed tree and appends to the tracked `.gitignore`, so it must be pointed at a copy, never at the clone evidence comes from. Did not finish Linux within the 30-minute / 5 GB budget. |
| SocratiCode 1.16.2 | MCP only, no CLI. Starts its own Qdrant and Ollama containers with published ports. Indexed Tock in 715 s with those and in 768 s against hand-started services, on CPU both times (its Ollama container requests no GPU); 2.5 GB Qdrant volume for 12,405 chunks; queries answer in 0.1–0.2 s and return plausible chunks, but not repeatably (above). Smoke test only. |
| graphify 0.9.106 | Code-only graph of Tock in 15 s, no services. The query seeds on label words of the question, so results centre on core files. Measured on Tock only. |
| raged (commit dbf64d4) | Needs Neo4j and Qdrant and ships only a compose file. Indexed 817 of Tock's 1,880 files in 713 s (podman-compose) and 886 s (hand-started services) using 4.8 GB of memory; each CLI query takes about 7.5 s; ranked test-harness functions first; its full-text half failed on a query containing `^`. Smoke test only. |

## 3. End to end: a blind run on Tock

`collect --blind` (generic probes only; the target's reference, its hints and
its own probes withheld), two independent arbiters over all 76 non-xref
mechanisms, a third on disagreements, one round of arbiter-requested probes.

| | Round 1 | After the evidence round |
|---|---|---|
| Arbiters A vs B, presence | 88.2%, kappa 0.81 | 100% on the re-decided set |
| Mechanisms to the tie-break | 13 | 3 |
| Agreement with reference: presence | 77.9%, kappa 0.66 | 83.1%, kappa 0.74 |
| D / S / A (rows both score present) | 62 / 69 / 69% of 13 | 77 / 73 / 82% of 22 |
| T_age / T_maintained | 92 / 62% | 95 / 64% |
| H_total (reference 1.33) | 0.71 | 1.14 |
| Reference rows where the run cites a reference file | 46% | 62% |

The filled evaluation passed every gate, including the strict checks of each
cited path, line range and commit against the pinned clone, in both rounds, and
`fill` reproduced it byte for byte.

Reading the result honestly:

- **Presence at 83% is only just above the same-class no-evidence baseline for
  Tock (82%).** The run earns its keep on the graded cells — D 77% against 5%,
  A 82% against 24%, S 73% against 48% — and on H_total (−0.19 against −0.52).
- **Round 1 failed in one way**: eleven mechanisms the reference scores present
  through language guarantees or the MPU came out absent, because the packets
  showed no evidence of those equivalents and the arbiters were told to use
  nothing else. The arbiters asked for 48 probes; with them the gap halved.
  The general ones (bounds-check panics, `#![forbid(unsafe_code)]`, presence
  of a global allocator, `MaybeUninit`) are now in `probes/generic.yaml`.
- **What is left is convention, not search.** The remaining presence
  disagreements are N/A-versus-absent and how far a language guarantee counts
  as the mechanism (the reference says N/A for allocator hardening on a kernel
  without a heap; the arbiters, shown Rust ownership, said present).
- **T_maintained from probe-found files (64%) is worse than from
  reference-cited files (77% on Tock)**: the top-ranked files include hubs
  whose history is not the mechanism's.
- **Cost**: about 1.74 million subagent tokens for this one system (1.03 M for
  round 1, 0.71 M for the evidence round). Packets total 0.3–0.45 MB; most of
  the cost is arbiters reading source around the hits. No measurement of the
  previous skill's cost exists to compare with.

Not done: the planned blind run on Zephyr, any run on a large kernel, cold
repeats to measure arbiter self-consistency, and the comparison arm with the
previous skill.

## 4. Against the targets set before the run

| Target | Result on Tock |
|---|---|
| Every gate passes | yes |
| Warm repeat byte-identical | yes (`fill`); `collect` digests identical across runs |
| Presence ≥ 90%, kappa ≥ 0.80 | 83.1%, 0.74 — not met |
| D ≥ 80% | 77.3% — not met |
| A ≥ 85% | 81.8% — not met |
| T_age ≥ 90% | 95.5% — met |
| T_maintained ≥ 75% | 63.6% — not met |
| S ≥ 70% | 72.7% — met |
| H_total within 0.10 | −0.19 — not met |

Tock is the hardest of the six for lexical evidence (a Rust kernel whose
hardening is largely architectural), so these are not predictions for Linux,
where probe retrieval is 90% rather than 46%. They are also from one run.

## 5. Defects the gates found in the reference data

- `evaluation-zephyr.yaml` cited `kernel/userspace/userspace.c` and
  `kernel/userspace/mem_domain.c`; at the pinned commit the files are
  `kernel/userspace.c` and `kernel/mem_domain.c`. Corrected in the research
  repository.
- `evaluation-netbsd.yaml`: 69 of 73 cited commit hashes are not ancestors of
  the pinned `netbsd-11` commit. They resolve only through an unrelated branch
  of the GitHub mirror (common ancestor in 1993), i.e. they come from an
  earlier conversion of the CVS history. Not changed.
