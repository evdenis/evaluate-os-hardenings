# Evaluating a system that is not in the catalogue yet

The pipeline needs three facts about a system before it can run: where its
source is and which commit is evaluated, what hardware the evaluated target
has, and which parts of the tree belong to that target. Everything else is
generic.

## 1. Register the system in the catalogue

The catalogue's `operating_systems` registry lives in the research repository
(`evaluation/taxonomy.yaml`), not in this skill. Add an entry there:

```yaml
  <id>:
    name: "<Name>"
    version: "<release>"
    kernel_type: monolithic | microkernel | hybrid | rtos
    repo_url: "https://…"
    clone_args: "--branch <tag>"          # full history; no --depth
    evaluated_ref: "<40-character commit SHA>"
    web: {kind: github | gitlab | gitiles | cgit, base_url: "https://…"}
```

`evaluated_ref` must be a commit, not a tag or branch name: every piece of
evidence is pinned to it. Then refresh the snapshot:

```bash
$EVALOS catalog sync --from <research repository>
$EVALOS doctor
```

The research repository keeps a few rosters of its own (the list of evaluated
systems its reports iterate, a schema enum, hardware classes for its
cross-system checks). Its `make check` names each one that still lacks the new
id; they are not needed for a pipeline run.

## 2. Describe the target in `probes/profiles.yaml`

```yaml
<id>:
  class: x86-64 | arm64 | mcu-cortex-m | <new class>
  target:
    arch: <architecture of the evaluated build>
    hw: [mmu, x86, speculation, …]       # see the vocabulary at the top of the file
  ignore: ['^tools/']                    # never searched
  out_of_target:                         # searched, but flagged
    - '^arch/(?!x86/)[^/]+/'
```

- `hw` decides applicability: a mechanism whose `requires_hw` is not covered is
  N/A without anyone being asked. Be exact about the evaluated target, not
  about what the project supports somewhere.
- `out_of_target` is what keeps "the tree contains it" from being read as "the
  target has it". List other architectures, other boards, other platforms.
- `class` picks the peers whose reference rows appear in packets as priors.
  A system alone in its class gets no priors.

## 3. Run it

```bash
$EVALOS clone <id> | sh
$EVALOS collect <id> --run <id>-first --blind
```

Look at the summary before adjudicating. A first run on a new system typically
shows many `absent (R-P0-NONE)` rows: either the mechanism is absent, or the
system names it in a way the generic probes do not know. The arbiters'
`requested_probes` are how the second case surfaces; after the run, move the
requested patterns that proved useful into `probes/os/<id>.yaml` (and the ones
that are not specific to this system into `probes/generic.yaml`) so the next
run finds them without asking.

There is no reference to compare a new system with. What the run reports
instead is how far the two arbiters agreed, which cells needed the third, and
which stayed open — treat low agreement on a category as a sign the evidence
for it is thin, not as a result.
