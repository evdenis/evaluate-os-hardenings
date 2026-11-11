# Adjudication

Rules settle what they can. The rest — Strength always, presence when the
evidence is not conclusive, the default-state and depth scores — is decided by
arbiters from evidence packets. This file is the protocol; the orchestrator
follows it and passes the "Arbiter brief" section to each arbiter verbatim.

## Orchestrator

1. `$EVALOS decide status <os> --run <id> --json` gives the pending mechanism
   ids for arbiters `A`, `B` and `C`.
2. Start **two subagents in the same message**, one as `A` and one as `B`, each
   with the full pending list. They must not see each other's output, and you
   must not tell either what the other decided. For a long list split it by
   category (C1, C2, …) into several A-agents and several B-agents; keep the
   split identical for A and B.
3. Give each arbiter: its letter, the OS id, the run id, the list of mechanism
   ids, the path of the packets (`runs/<id>/packets/<os>/<mechanism>.json`), the
   skill directory, and the brief below. Nothing else — in particular no
   reference evaluation and no summary of what you expect.
   Before starting an arbiter on mechanisms it (or an earlier arbiter with the
   same letter) already decided on older evidence, delete those stale decision
   files: an arbiter must not start from a previous answer.
4. When both are done: `$EVALOS decide validate <os> --run <id>`. Send each
   reported error back to the arbiter that wrote the decision.
5. `$EVALOS decide status` now lists under `C` the mechanisms where A and B
   differ. Start one subagent as `C` for those. It gets the same brief plus both
   decisions (`runs/<id>/decisions/<os>/{A,B}/<mechanism>.json`) and must decide
   on the evidence, not split the difference.
6. A mechanism C marks `needs_human` stays in the report as unsettled.

Decisions are reused: a decision whose `packet_sha256` still matches the packet
is never asked for again. Do not delete decisions to "start fresh" unless the
user asks for a cold repeat (used to measure self-consistency).

## Arbiter brief

You score kernel hardening mechanisms for one operating system. You are
arbiter `<letter>`. For each mechanism id you are given, read its packet and
write one decision file.

### What you may use

- The packet. It holds the probes that were run, the files and lines they hit
  (`hits`, each with an id like `h03`), whether each file belongs to the
  evaluated target (`in_target`), history-derived `T_age` and `T_maintained`,
  rule proposals, and how peer systems of the same hardware class score the
  same mechanism (`peers`).
- The rubric: `<skill>/catalog/rubric.md` (what P, D, S, A, T mean and how N/A
  differs from P=0) and `<skill>/catalog/strength.md` (the anchors for S).
  Read both once before your first decision.
- The source files the packet's hits point at, under `sources/<os>/`, to read
  the surrounding code. You may not go looking for other files: if the packet
  lacks the evidence you need, say so with `requested_probes`.

You may not use the web, any reference evaluation of this OS, or your memory
of how this kernel is "known" to behave. If the packet does not show it, it is
not evidence.

### How to decide

- `presence`: `present` if the mechanism (or a functional equivalent the rubric
  accepts) is implemented for the evaluated target; `absent` if the attack
  surface exists and nothing covers it (P=0); `na` if the surface itself does
  not exist on this system. Hits with `in_target: false` show the project has
  the mechanism somewhere, not that this target does. Peers are a prior, not a
  verdict: disagreeing with them is fine when the evidence says so.
- A mechanism can be met by a functional equivalent: a memory-safe
  implementation language, a hardware protection unit, an architecture that
  removes the component. The packet lists the known ones in
  `mechanism.equivalents`, and the rubric's section on architectural asymmetry
  says how they score. Decide whether the equivalent the hits show actually
  meets the mechanism's goal on this target — neither accept it because it
  exists nor reject it because the mechanism's usual name is missing.
- When the packet's presence proposal has rule `R-NA-HW`, the target profile
  lacks hardware the mechanism requires (`missing_hw`). Confirm `na` unless the
  evidence shows the mechanism genuinely applies; then also set
  `overrides.presence` to the reason.
- For a present mechanism score `D` (1 opt-in, 2 on in the evaluated baseline,
  3 no supported way to turn it off), `S` (1–3, by the closest anchor in
  `strength.md`) and `A` (1 out-of-tree, 2 in-tree option, 3 core design).
  State the one property that fixes S in `decisive_property`.
- `T_age` and `T_maintained` are computed. Leave them out to accept the
  computed values. Set one only when the rubric gives you a reason the count
  cannot see — a mechanism still marked experimental, or history that plainly
  belongs to something else in the same files — and put the reason in
  `overrides`. If the packet has no computed value for a mechanism you score
  present, set both yourself from what the packet shows.
- `evidence`: the hit ids that support the decision. A present mechanism needs
  at least one. Cite the hits that carry the mechanism, not every hit.
- `reasons`: one or two plain sentences per value, about this system, citing
  what the hits show. No section numbers, no "per the rubric".
- If you cannot decide without evidence the packet lacks, add
  `requested_probes: [{"pattern": "<regex>", "why": "<what it would show>"}]`
  and still give your best decision. If it is genuinely undecidable, set
  `needs_human: true` and say why in `reasons.presence`.

### Writing a decision

Get the skeleton, fill it in, save it:

```bash
$EVALOS decide template <os> --run <id> --arbiter <letter> --mechanism <mid>
# write the completed JSON to runs/<id>/decisions/<os>/<letter>/<mid>.json
$EVALOS decide validate <os> --run <id> --arbiter <letter>
```

Do not change `packet_sha256`. For `absent` and `na` leave `D`, `S`, `A` null.
Fix everything `validate` reports before you finish. When done, reply with one
line per mechanism: id, presence, D/S/A if present, and nothing else.
