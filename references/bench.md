# Benchmarking the pipeline

Benchmarks against reference evaluations (`--golden`, by default
`./evaluation`) and kernel clones (`./sources`). All write JSON with `--out`;
reports that were kept are under `bench/`. The target each kernel is measured
against (architecture, baseline paths) is fixed in `bench/targets.yaml`.

Reference evaluations are not ground truth: they are careful evaluations by the
same project, incomplete in what they cite, and possibly known to the model.
Report results as agreement with the reference.

## 1. No-evidence baseline

```bash
$EVALOS baseline            # every system, predicted from the others
```

Predicts each cell of a system as the most common value among the other
systems' references. An evaluator's agreement with a reference means something
only above this.

## 2. Status rules

```bash
$EVALOS bench-status
```

Predicts "not applicable" for every reference system from the architecture
table alone and compares with the references; needs no clone. A false N/A is a
defect in `probes/profiles.yaml` or in a mechanism's `requires_hw`.

## 3. History rules

```bash
$EVALOS bench-history <os…> --out runs/bench/history.json
```

Recomputes `T_age` and `T_maintained` from the files each reference row cites
and compares with the reference values, for every window anchor and file scope.
Run it after changing anything in `evalos/history.py`.

## 4. Retrieval

```bash
$EVALOS bench-retrieval <os…> --out runs/bench/retrieval.json \
    [--external fts] [--external ccc] [--external cbm] [--external graphify] \
    [--tools <dir with bin/ and home/>]
```

For each mechanism a reference marks present, every arm returns a ranked file
list that is scored against the reference's `source_files`
(Success@k, Recall@k, MRR; all cited files and non-hub files separately).

| Arm | What it may use |
|---|---|
| `name` | Control: paths matched against words of the mechanism's name |
| `generic` | `probes/generic.yaml` only — what a run uses |
| `loo` | generic + terms mined from every other system's reference (benchmark only) |
| `own` | generic + terms and paths mined from this system's reference (upper bound) |
| `fts` | SQLite FTS5 BM25 over whole files; query = mechanism name |
| `ccc` | cocoindex-code embeddings; query = mechanism name |
| `cbm`, `cbm-sem` | codebase-memory-mcp graph search (BM25 / embeddings) |
| `graphify` | graphify code graph query |

The same command prints how often rule-proposed presence matches the reference
and a digest of the rankings; two runs over the same inputs must print the same
digest.

External tools are installed outside the skill (`uv tool install` into
`<tools>/`, binaries under `<tools>/`), run with a private `HOME`, and — when a
tool writes into the tree it indexes — pointed at a copy of the checked-out
files, never at the clone evidence is collected from.

## Adopting an index backend

An index becomes a pipeline stage only if, on the large trees and without
using the target's own reference, it

1. beats the probe catalogue's Success@10 by ten points, or finds a reference
   file for at least 30% of the rows where the probes find none (then it is a
   fallback, queried only for those rows);
2. returns identical rankings on repeated queries and after a rebuild;
3. builds for the largest tree in 30 minutes and 5 GB, answers in 2 s, needs no
   root and no long-running service;
4. does not grow the median packet by more than a quarter.

## 5. End to end

A run followed by `$EVALOS diff runs/<id> <label> --cells` is the end-to-end
benchmark, and `$EVALOS stability <label> --run <id>` over six votes is the
reproducibility one (see `adjudication.md`). Record, with both: what was
settled by rule, agreement between the votes, the gap reports, and the subagent
token totals.
