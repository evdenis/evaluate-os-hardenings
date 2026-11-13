# Default state (D) from configuration facts — 2026-11-13

This iteration made the default-state score depend on looked-up configuration
instead of on what an arbiter reads into a search hit. The program now reads
each tree's option system and the baseline configuration of the evaluated
target, and a separate vote asks arbiters which listed switch controls a
mechanism.

It half worked. Agreement of D with the reference evaluations rose from 48% to
71% on the five kernels the rule was tuned on and from 41% to 56% on five
kernels held out, short of the 75% and 65% that were set as targets. On two
kernels never run before (FreeRTOS, Contiki-NG) D agrees on none of ten rows.
Stability got worse, not better: Linux and Zephyr dropped below the bar they
met before.

The gain comes from the looked-up configuration, not from the new vote.
Computing D with no default-state vote at all — from the switch the presence
arbiters already cite, read through the same facts — agrees with the
references on more rows than the vote does. The recommendation at the end
follows from that.

Arbiters were Claude Sonnet at effort high. The D rule was frozen at commit
`00d1c78` (tag `meas-d2`) before any held-out kernel was voted on. Raw data is
in `data/`.

## What was built

- **Configuration facts** (`evalos/config/`). Option systems are recognised by
  file format, never by system name: Kconfig, BSD `config(8)` files, Cargo
  features, CMake `config_option`, C default-macro tables. For a source line
  the program works out which options its compilation depends on (preprocessor
  conditions, Rust `cfg`, build rules, BSD file lists).
- **A baseline as input.** `collect --baseline-config <file>` names what
  "default" means: Fedora's `.config` for Linux, `GENERIC` for the BSDs, a
  CMake cache script for seL4, Cargo manifests for Tock and Redox, a C header
  for FreeRTOS and Contiki-NG, and for Zephyr and NuttX a short overlay
  transcribed from the reference's own baseline sentence. Its hash is pinned in
  the run manifest.
- **Default-state packets and votes.** For each mechanism that goes to the
  presence vote, a packet lists the build options and run-time settings found
  near its hits, each with its state in the baseline. Arbiters answer which
  one switches the mechanism and whether the mechanism is on. D is 3 with no
  switch, 2 when on, 1 when off, with a ceiling of 2 for hardware-gated and
  per-process mechanisms.

Two collects of one tree give byte-identical packets (checked on FreeRTOS, 101
packets). Changing one line of the baseline configuration changes the manifest
pin and exactly the one packet that lists that option.

## Results

D agreement counts rows that both the run and the reference find present. The
stability columns compare every pair of disjoint three-vote groups out of six
votes (10 pairs) as two runs; the bar is at least 98% of cells identical and
`H_total` within 0.02. "Before" is the previous iteration's final run of the
same tree.

| Kernel | Role | D before | D after | Worst pair before | Worst pair after | Bar before → after |
|---|---|---|---|---|---|---|
| Tock | tuning | 13/16 | 14/16 | 100% | 100% | met → met |
| seL4 | tuning | 5/5 | 5/5 | 94.4% | 94.4% | no → no |
| Zephyr | tuning | 10/20 | 12/20 | 100% | 97.7% | met → **no** |
| FreeBSD | tuning | 13/31 | 20/31 | 97.6% | 96.4% | no → no |
| Linux | tuning | 20/54 | 39/54 | 98.1% | 97.8% | met → **no** |
| NetBSD | held out | 6/23 | 15/23 | 90.3% | 90.3% | no → no |
| OpenBSD | held out | 9/27 | 13/27 | 93.7% | 93.7% | no → no |
| Fuchsia | held out | 10/27 | 11/27 | 98.2% | 98.7% | met → met |
| NuttX | held out | 5/8 | 5/8 | 100% | 100% | met → met |
| Redox | held out | 11/14 | 11/14 | 100% | 100% | met → met |
| FreeRTOS | unseen | — | 0/5 | — | 94.6% | — → no |
| Contiki-NG | unseen | — | 0/5 | — | 94.1% | — → no |

| Measure | Before | After | Target |
|---|---|---|---|
| D agreement, tuning kernels | 61/126 (48.4%) | 90/126 (71.4%) | ≥ 75% |
| D agreement, held-out kernels | 41/99 (41.4%) | 55/99 (55.6%) | ≥ 65% |
| D agreement, unseen kernels | — | 0/10 | — |
| D cells that differ between two runs while presence does not, tuning | 4 pair-cells | 50 | no worse |
| The same, held-out | 22 | 36 | no worse |
| Kernels meeting the stability bar (of the ten) | 6 | 4 | none lost |

Every run passes `check --strict`. The two unseen kernels were run end to end
from a tree, an architecture and configuration headers; their presence agrees
with the references on 75.3% (FreeRTOS) and 87.0% (Contiki-NG) of mechanisms.
Both miss the stability bar on one presence packet (C5e.1), not on D.

## Where D is right and where it is not

Whether the program found a switch decides the outcome.

| How D was settled | Tuning | Held out | Unseen |
|---|---|---|---|
| A switch was named | 64/88 (72.7%) | 19/26 (73.1%) | 0/1 |
| No switch named | 22/34 (64.7%) | 32/69 (46.4%) | 0/9 |
| By rule, no vote | 4/4 | 4/4 | — |

With a switch in hand the rule carries over to kernels it was not tuned on: 73%
in both groups. The held-out shortfall is the other row. There the arbiters
answer "no switch", which scores 3 — always on, the highest value. In 34 of
the 37 held-out misses of that kind the reference says 1 or 2 (12 of 12 on the
tuning kernels, 9 of 9 on the unseen ones). "No switch found" is being read as
"no switch exists".

How often the packet lists any build option explains the per-kernel spread:

| Kernel | Default-state packets | With a build option | With a run-time setting |
|---|---|---|---|
| Linux | 69 | 67 | 39 |
| Zephyr | 41 | 35 | 0 |
| NuttX | 35 | 31 | 0 |
| FreeBSD | 62 | 31 | 36 |
| NetBSD | 55 | 29 | 27 |
| OpenBSD | 62 | 18 | 0 |
| seL4 | 17 | 9 | 0 |
| FreeRTOS | 15 | 5 | 0 |
| Contiki-NG | 16 | 1 | 0 |
| Fuchsia | 50 | 0 | 4 |
| Tock | 19 | 0 | 0 |
| Redox | 21 | 0 | 0 |

Fuchsia has no baseline configuration and its GN build files are not read.
OpenBSD declares few options. On FreeRTOS the C-macro reader lists names that
are not options (`__asm` from another port's header, `NULL`,
`portPRIVILEGE_BIT`), and `configCHECK_FOR_STACK_OVERFLOW`, which the baseline
header sets, appears in no packet. Tock and Redox have almost nothing to
switch, and the references agree (mostly 3).

## Stability

The new vote added run-to-run differences of its own. Packets on which D
differs between two runs although presence does not (pairs out of 10):

| Kernel | Packets |
|---|---|
| Linux | C3b.1 (10), C5c.1 (4) |
| Zephyr | C5e.3 (10), C1b.2 (6) |
| FreeBSD | C3d.2 (10), C6.1 (10) |
| NetBSD | C1b.1 (10), C4.5 (4) |
| OpenBSD | C7c.2 (10), C3d.2 (4) |
| Fuchsia | C3d.1 (4), C3d.2 (4) |

Two causes account for the even splits.

- **A run-time setting with no initial value shown.** The instructions prefer
  a run-time setting over a build option that is on, and say to answer "not
  active" when the setting's initial value is not shown. About half the
  arbiters apply that literally and half read the setting's name: on Linux
  page-table isolation all six chose the boot parameter `nopti`, three
  answered active and three not. On the tuning kernels 46 of 732 answers were
  given under that fallback.
- **"No switch" against "a switch that is off".** When the listed option is
  only loosely tied to the mechanism, arbiters split on whether it is the
  mechanism's switch, and the two readings are two points apart (3 against 1).

Six ways of combining the stored answers differently were tried without new
votes; they give 86 to 89 agreeing rows of 122 and 30 to 66 flips of 1,220,
so the way votes are combined is not the lever.

## The default-state vote against no vote

`bench_default.interim_d` was written before any default-state vote as a
baseline: it takes the switch the presence arbiters already cite in their
answers, looks that hit up in the same configuration facts, and falls back on
the arbiter's own on/off answer where the facts say nothing. Same rows, same
three-vote groups, no extra model call:

| Group | Rows | Default-state vote | From presence votes and facts | Flips, vote | Flips, no vote |
|---|---|---|---|---|---|
| Tuning | 122 | 86 (70.5%) | 91 (74.6%) | 50/1,220 | 30/1,220 |
| Held out | 95 | 51 (53.7%) | 61 (64.2%) | 28/950 | 58/950 |
| Unseen | 10 | 0 | 1 | 0/100 | 3/100 |

(Rows here are the vote-settled ones, so the counts differ slightly from the
table above; adding the four rule-settled rows of each group gives 95/126,
75.4%, and 65/99, 65.7%, on the basis of the targets.) Without the vote,
agreement is higher in every group. The presence arbiters see every hit of a
mechanism, while a default-state packet shows only the best-ranked few and so
misses the switch more often. Flips are lower on the tuning kernels and higher
on the held-out ones: 88 against 78 over the ten kernels. The vote took 18 of
the 42 arbiter batches of a full run of the twelve kernels.

## The two rounds on the tuning kernels

| Round | Questions | D agreement | Flips | Packets with differing votes |
|---|---|---|---|---|
| 1 | switch, active, opt-in | 84/122 (68.9%) | 16/1,220 | 7 |
| 2 (frozen) | switch, active; run-time settings and option declarations listed; ceiling extended to four more hardware-gated mechanisms | 86/122 (70.5%) | 50/1,220 | 13 |

The opt-in question ("does the protection still need a per-process, policy or
call-site opt-in") was requested for this iteration and measured in round 1.
Over 122 rows and six votes it was answered yes on four packets and changed
three settled values, none toward the reference, so it was removed as the plan
provided. Round 2 was the one revision the plan allowed. It gained two rows
and tripled the flips, by the first cause above.

## Offline checks

Run before any vote, against what the references state (ten kernels, frozen
code):

| Check | Result | Target |
|---|---|---|
| The resolver gives the state the reference states for an option | 123/147 (83.7%) | ≥ 85% |
| The option a reference bases D on is among the listed switches | 87/115 (75.7%) | ≥ 80% |
| D from stored presence votes and facts, six votes | 153/217 (70.5%) | ≥ 70% |

## Reference rows worth a second look

`data/d-review-rows.json` lists 43 reference rows whose D does not follow from
the options the row itself names, as looked up in the baseline. The list is
mechanical and includes false alarms (options with a negative sense such as
NetBSD's `INSECURE`, and names mentioned in passing).

- **Scored 1 although every named option is on (26 rows).** The clear cases
  score a mechanism as off because it still needs a policy, a mount or a
  per-process request: Linux C1e.6, C1e.7, C1f.1, C6.2, C6.5, C7a.3, C7d.1;
  FreeBSD C5c.1; FreeRTOS C1e.3, C5a.1, C5b.2. The rubric does not state this
  reading, and no question put to arbiters recovered it.
- **Zephyr's header and rows disagree.** The reference's baseline sentence
  includes TrustZone-M, MCUboot and TF-M; rows C5b.2, C5d.1, C6.1 and C6.2
  score those as opt-in. The overlay follows the header, so the run scores
  them on.
- **Scored 2 although every named option is off (12 rows)** and **scored 3
  although the row names a settable option (5 rows).**

Separately, `make check` in the research repository now reports one evidence
path in the NuttX reference that does not exist at the evaluated commit
(`syscall/syscall_lookup.h`; the file is `include/sys/syscall_lookup.h`). It
shows only now because the NuttX clone was added for these runs.

## Cost

| Stage | Arbiters | Tokens |
|---|---|---|
| Round 1, D on five tuning kernels | 42 | 3.32 M |
| Round 2, D on five tuning kernels | 48 | 3.99 M |
| D on five held-out kernels; presence and D on two unseen kernels | 72 | 5.19 M |
| Total | 162 | 12.5 M |

## Limits

- All ten earlier kernels were visible while the causes of D disagreement were
  diagnosed. Only FreeRTOS and Contiki-NG are unseen, and they contribute ten
  rows.
- The comparison with "no vote" was made after the held-out results were
  known. The no-vote rule itself was fixed in the code before any vote, but
  adopting it is a new design and needs its own held-out check; Hurd, Fiasco
  and Plan 9 have references and have not been run.
- The reference evaluations are careful work, not ground truth. About a fifth
  of their D values follow readings the rubric does not state.
- Flip counts rest on a handful of packets per kernel. Seven against thirteen
  split packets between the two rounds could be chance.

## What follows

1. **Drop the default-state vote** and settle D from the switch the presence
   arbiters cite, read through the configuration facts. It agrees with the
   references on more rows, costs no votes, and removes the packets that split
   on run-time settings.
2. **Stop scoring "nothing found" as 3.** Of 112 rows where no switch was
   named, 54 agree with the reference, and all but three of the misses are a
   reference 1 or 2 scored 3. What to score instead needs evidence of its own;
   it should be decided on the tuning kernels and checked on fresh ones.
3. **Raise switch recall where it is lowest**: GN arguments (Fuchsia), make
   variables, and a C-macro reader limited to the evaluated target and to
   names that guard code.
4. **Look up initial values of run-time settings** across files, so that a
   sysctl's or boot parameter's default is a fact and not a reading.
5. **Presence is still what keeps most kernels below the bar.** A presence
   flip costs six cells; six of the eight kernels below the bar are there for
   one to three such packets.
