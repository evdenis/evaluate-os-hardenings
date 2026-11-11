# Strength scoring anchors

This document is the normative companion to the Strength (`S`) dimension in
`os-hardening-research-spec.md`. It exists to give equivalent hardening
implementations the same score across operating systems.

## 1. What Strength measures

Strength measures the effectiveness and coverage of the implementation variant
selected for the evaluation. It does not measure whether that variant is the
default, how deeply it is integrated, how old it is, or how widely it is used.

- Default posture belongs to `D`.
- Architectural integration belongs to `A`.
- Age and maintenance belong to `T`.
- `D` and `S` must describe the same variant. Do not score the strength of an
  optional maximum configuration while using the default state of a weaker one.
- Normal privileged administration is not a bypass. A bypass is an attacker
  technique that defeats the mechanism within the mechanism's stated threat
  model.
- Compiler or hardware availability alone is not an implementation. If the
  evaluated target cannot enforce the mechanism, use `P=0` or `N/A` according
  to the applicability rules; do not award a non-zero `S`.

Every rationale covered by an anchor below uses this form (without naming
this document or its section numbers — evaluation YAMLs are published, and
this rubric is internal):

> `S=N; decisive property: ...`

If two systems use the same primitive with the same protected objects and
enforcement coverage, they receive the same `S`. A different score must name a
decisive difference in coverage, granularity, entropy, enforcement, known
bypass, or proof scope.

## 2. Global scale

| Score | Meaning | Required evidence |
|---|---|---|
| `S=0` | No applicable implementation (`P=0` or `N/A`). | Presence/applicability rationale. |
| `S=1` | Meaningful but narrow, diagnostic, coarse, or readily bypassed protection. | Protected subset and a concrete limitation or bypass. |
| `S=2` | Strong enforcement that materially raises exploitation difficulty, with important coverage gaps or residual bypasses. | Enforcement path, coverage boundary, and known limitations. |
| `S=3` | Comprehensive enforcement for the stated surface with no known practical bypass in the evaluated threat model. | Full coverage evidence and a bypass search. |

`S=3` is not awarded merely because a mechanism is hardware-backed, mandatory,
formally described, or enabled by default. Those facts affect the score only
when they change effectiveness or coverage.

## 3. Stack corruption defenses

Applies to stack sentinels, compiler canaries, hardware stack limits, guard
regions, and equivalent return-state protection.

| Score | Anchor |
|---|---|
| `S=1` | Post-hoc watermark/sentinel checking, or canaries covering only a narrow function subset; corruption can occur before detection. |
| `S=2` | Broad compiler canary coverage, a guard region with finite granularity, or an enforced stack limit that reliably stops ordinary linear overflow but leaves non-linear writes or uncovered stacks. |
| `S=3` | Complete protected-stack coverage with precise enforcement, or protected return state that is isolated from ordinary writable memory and has no practical bypass for the stated primitive. |

Opt-in versus default compiler flags affect `D`, not this anchor. A context
switch check and a periodic stack high-water check are both post-hoc `S=1`
unless one prevents the write before adjacent state is corrupted.

## 4. Sanitizers and language-enforced memory safety

Applies to KASAN/ASAN, UBSAN, bounds checking, checked user-copy abstractions,
and memory-safe kernel languages.

| Score | Anchor |
|---|---|
| `S=1` | Diagnostic checks cover selected operations, builds, or object classes and are unsuitable for broad production enforcement. |
| `S=2` | Broad spatial or undefined-behaviour instrumentation with material blind spots, performance-driven exclusions, unsafe escape paths, or no temporal coverage. |
| `S=3` | The evaluated kernel surface is comprehensively subject to enforced spatial and temporal safety, with unsafe code isolated and audited or an equivalent proof covering that surface. |

ASAN and KASAN with equivalent instrumentation coverage are scored equally.
Rust does not automatically imply `S=3`: the rationale must account for unsafe
code, assembly, FFI, raw pointers, and allocator lifetime boundaries.

## 5. Allocator, UAF, and object-lifetime defenses

| Score | Anchor |
|---|---|
| `S=1` | Poisoning, debug-only checks, simple consistency assertions, or delayed detection without protecting allocator control data. |
| `S=2` | Production hardening such as freelist encoding, integrity checks, randomization, quarantine, or refcount saturation, but with a material unprotected allocator/object class or known reuse bypass. |
| `S=3` | Comprehensive metadata integrity and temporal protection across the evaluated allocation surface, such as enforced tagging or ownership/proof coverage with no practical reuse bypass. |

If no general-purpose allocation or free surface exists after boot, allocator
hardening is `N/A`; do not score the absence as a strong allocator.

## 6. Execute permissions and privileged memory access

Applies to kernel/user W^X, NX/XN/PXN, SMEP/PAN-style execution controls,
SMAP/usercopy mediation, and execute-only mappings.

| Score | Anchor |
|---|---|
| `S=1` | Software convention, link-time layout, or partial checks that leave ordinary writable-executable or privileged-access paths. |
| `S=2` | Hardware-enforced permissions cover the principal mappings or transitions but leave important aliases, shared regions, privileged modes, or architecture-specific gaps. |
| `S=3` | Hardware enforcement covers every relevant mapping and privilege transition in the evaluated configuration, with no writable alias or practical policy bypass. |

The fact that fully compromised privileged code can reprogram an MPU/MMU does
not by itself lower `S`; compare the protection against the pre-compromise
attacker model. MPU implementations with identical region coverage receive the
same score across RTOSes.

Control-register pinning (C1e.9) is scored against a kernel attacker who has a
control-flow or write primitive but not arbitrary code execution. A software
post-write check in the control-register accessors that reverts a cleared bit
(Linux x86 CR0/CR4 pinning) is `S=2`: it defeats direct calls and jumps to the
write instruction, but it covers only the listed bits and does not stop an
unintended move-to-CR gadget or a page-table attack on the pinned values.
`S=3` needs a hardware lock that holds until reset (for example the Armv8-M
MPU/SAU/VTOR configuration locks) over every security-relevant field.
Re-programming the MPU on each context switch from mutable kernel state is not
pinning.

## 7. Control-flow integrity

Applies to forward-edge CFI, return-address protection, PAC/BTI, shadow call
stacks, and equivalent control-flow proofs.

| Score | Anchor |
|---|---|
| `S=1` | Coarse target sets, partial module coverage, or a single control-flow edge class with established practical bypasses. |
| `S=2` | Fine-grained enforcement across most compiled kernel code, with uncovered assembly, modules, type confusion, signing-oracle, or key-management limitations. |
| `S=3` | Comprehensive forward- and backward-edge enforcement, or proof coverage, across the evaluated kernel with no known practical bypass. |

Hardware backing does not raise the score unless it improves the decisive
coverage or bypass resistance.

## 8. Capability, syscall, MPU, and TrustZone isolation

| Score | Anchor |
|---|---|
| `S=1` | Advisory checks, broad domains, post-hoc validation, or a small protected subset while most authority remains ambient. |
| `S=2` | Enforced compartments, memory domains, syscall mediation, or secure/non-secure attribution with coarse regions, shared privileged services, or incomplete object mediation. |
| `S=3` | Fine-grained complete mediation with unforgeable authority and comprehensive isolation of the evaluated subjects/objects, or a proof covering those properties. |

TrustZone scaffolding without a complete board attribution and gateway policy is
at most `S=2`. The number of syscalls is not itself a strength score: assess
validation granularity and authority mediation.

## 9. Boot and executable-object integrity

| Score | Anchor |
|---|---|
| `S=1` | Integrity measurement or optional verification covers a narrow/late stage and does not prevent execution of an untrusted principal path. |
| `S=2` | Cryptographic enforcement protects the main boot or load path, but leaves rollback, mutable configuration, unsigned extensions, or a later loading path. |
| `S=3` | The complete evaluated chain and executable-object lifecycle are enforced with trusted keys, rollback/tamper resistance, and no unsigned bypass path. |

Whether enforcement is enabled by the standard configuration belongs to `D`.

## 10. Speculative-execution and shared-core defenses

| Score | Anchor |
|---|---|
| `S=1` | Partial software sequence or sanitization covers selected gadgets/paths and has known residual variants. |
| `S=2` | Architecture-supported mitigation substantially covers the vulnerability class but retains sibling-thread, firmware, or variant-specific exposure. |
| `S=3` | The relevant sharing/speculation primitive is removed or comprehensively isolated for the evaluated threat model, such as disabling SMT for cross-thread leakage. |

Score each vulnerability class independently. A mitigation for one Spectre
variant does not supply strength for another.

## 12. Review procedure

1. Identify the exact implementation variant used for `D` and `S`.
2. Select the closest family anchor and record the decisive property.
3. Compare every OS with the same mechanism ID and implementation profile.
4. Search public bypass literature and source history at the frozen baseline.
5. Use the same score for the same profile. Document a higher or lower score
   only with a concrete difference named in the rationale.
6. Record substantive anchor or equivalence-profile changes in this document.

### Revision notes

- 2026-07-21: Initial cross-OS anchors established for the full evaluation
  ultrareview.
- 2026-11-10: Added the C1e.9 control-register pinning anchor (§6).
