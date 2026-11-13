# evaluate-os

A Claude Code skill, and the `evalos` program behind it, for evaluating an
operating-system kernel against a catalogue of hardening mechanisms.

Every mechanism gets five scores — Presence, Default mode, Strength,
Architectural depth, Maturity — combined as
`H(M) = P × (w_d·D + w_s·S + w_a·A + w_t·T)`. The catalogue, the rubric and the
reference evaluations come from the
[os-hardening-evaluation-research](https://github.com/evdenis/os-hardening-evaluation-research)
project; this repository holds the machinery that produces an evaluation and
checks it.

## How a run works

```
tree + target ──► collect ──► votes ──► reconcile ──► fill ──► check ──► score / diff
                  (probes,     (closed    (majority,    (YAML)   (schema,
                   history,     answers,   median,                contract,
                   rules)       packets    agreement)             evidence)
                                only)
```

A run is described by a source tree and a target — an architecture and,
optionally, the in-tree paths of the evaluated board or configuration. Nothing
in this repository is specific to one operating system: there is one probe
catalogue, one path-classification vocabulary and one architecture table, and a
kernel that has never been evaluated is run the same way as any other.

- **collect** is deterministic. It runs the probe catalogue over the tree,
  classifies every hit as belonging to the evaluated target or not, derives
  maturity from Git history, and settles by rule everything that needs no
  judgement: cross-references, "not applicable" (from the architecture table
  and from surface facts), "absent" where nothing matches, and the mechanisms a
  memory-safe kernel language provides. Same inputs, same bytes.
- **votes** are where a model is used, and only there. Independent arbiters
  answer closed questions from a packet alone: does something meet the
  catalogue's definition of the mechanism; and, for its default state, which
  of the switches the program found controls it and whether it is on given the
  state shown. How an option is set in the evaluated baseline is looked up,
  never judged. D is computed from the answers, S is the catalogue's nominal
  strength of the mechanism class, A follows from D. Votes are combined by
  majority and median; no arbiter sees another's answer.
- **fill** writes the evaluation YAML from packets and settled cells, with
  every sentence assembled by the program: two runs that settle the same cells
  write the same bytes. **check** runs every gate; **diff** compares a run with
  a reference evaluation cell by cell; **stability** measures how much two
  independent sets of votes differ.

`SKILL.md` is the procedure the agent follows; `references/` holds the vote
protocol, the arbiters' instructions and the benchmark notes.

## Layout

| Path | What it is |
|---|---|
| `SKILL.md`, `references/` | The skill |
| `evalos/` | The program: `python -m evalos <command>` |
| `evalos/scoring_core.py` | Canonical scoring arithmetic and the evaluation contract |
| `catalog/` | Snapshot of the catalogue: taxonomy, schemas, rubric (generated) |
| `probes/generic.yaml` | Search probes, one entry per mechanism; the same for every tree |
| `probes/facts.yaml` | Surface facts that decide "not applicable", with their probes |
| `evalos/config/` | Readers of option systems (Kconfig, BSD config, Cargo, CMake, C macros) and of what a line is compiled under |
| `probes/profiles.yaml` | Architecture table and the vocabulary that classifies paths |
| `tests/` | `make test` |
| `bench/` | Benchmark reports; `bench/targets.yaml` names the targets they use |

## Using it

```bash
uv sync
uv run python -m evalos doctor
```

From a directory that holds `sources/` (kernel clones) and, optionally,
`evaluation/` (reference evaluations):

```bash
evalos="uv run --project /path/to/evaluate-os python -m evalos"
$evalos collect mykernel --run demo --tree /path/to/checkout --arch x86_64 \
    --baseline-config /path/to/its.config
$evalos decide prompts mykernel --run demo --out runs/demo/prompts.json
# … one arbiter per prompt (references/adjudication.md) …
$evalos decide reconcile mykernel --run demo
$evalos fill mykernel --run demo
$evalos score mykernel --dir runs/demo
```

## Relation to the research repository

The research repository mounts this one as a submodule at
`.claude/skills/evaluate-os`. Its `scripts/scoring_lib.py`, `check_commits.py`,
`check_evidence_links.py` and `print_clone_commands.py` are thin shims over
`evalos`, so the paper, the viewer's parity tests and a pipeline run all use the
same arithmetic and the same validators. The catalogue snapshot here is
regenerated from that repository with `make catalog-sync`; its `make check`
fails when the snapshot is stale.

## Development

```bash
make check          # lint, type check, tests
make catalog-check  # snapshot matches the research repository
```
