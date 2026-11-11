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
clone ──► collect ──► adjudicate ──► reconcile ──► fill ──► check ──► score / diff
          (probes,     (two arbiters,  (kappa,      (YAML)   (schema,
           history,     packets only)   tie-break)            contract,
           proposals)                                         evidence)
```

- **collect** is deterministic: it runs the probe catalogue over the source tree
  pinned to the catalogue's commit, derives maturity from Git history, and
  writes one canonical-JSON evidence packet per mechanism. Same inputs, same
  bytes.
- **adjudicate** is where a model is used, and only there: two independent
  arbiters decide the cells no rule can settle, from the packet alone. A
  decision names the packet it was made on by hash, so it is reused as long as
  the evidence is unchanged and never applied to different evidence.
- **fill** writes the evaluation YAML from packets and decisions; nobody edits
  scores by hand. **check** runs every gate; **diff** compares a run with a
  reference evaluation cell by cell.

`SKILL.md` is the procedure the agent follows; `references/` holds the arbiter
protocol, the new-system checklist and the benchmark notes.

## Layout

| Path | What it is |
|---|---|
| `SKILL.md`, `references/` | The skill |
| `evalos/` | The program: `python -m evalos <command>` |
| `evalos/scoring_core.py` | Canonical scoring arithmetic and the evaluation contract |
| `catalog/` | Snapshot of the catalogue: taxonomy, schemas, rubric (generated) |
| `probes/generic.yaml` | OS-agnostic search probes, one entry per mechanism |
| `probes/profiles.yaml` | Per-system target description: hardware, what is out of target |
| `probes/os/` | System-specific probes (not used in blind runs) |
| `tests/` | `make test` |
| `bench/` | Benchmark reports |

## Using it

```bash
uv sync
uv run python -m evalos doctor
```

From a directory that holds `sources/` (kernel clones) and, optionally,
`evaluation/` (reference evaluations):

```bash
evalos="uv run --project /path/to/evaluate-os python -m evalos"
$evalos clone tock | sh
$evalos collect tock --run demo --blind
$evalos decide status tock --run demo
# … arbiters write decisions (references/adjudication.md) …
$evalos decide reconcile tock --run demo
$evalos fill tock --run demo
$evalos check tock --dir runs/demo --strict
$evalos diff runs/demo tock --cells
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
