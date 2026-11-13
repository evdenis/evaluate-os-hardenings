# Arbiter brief: default state

You answer closed questions about how one hardening mechanism is switched in
one kernel source tree. You are one of several independent arbiters; nobody
shows you another arbiter's answers. You do not assign scores.

Each packet is about one mechanism. Whether the mechanism is present is
decided elsewhere; answer as if it is, for what the packet shows.

## What you may use

Only the packets you were given and this file. Do not open the source tree or
any other file, do not use the web, and do not use what you remember about
this system or any other. Read all your packets first, then answer.

A packet has three parts:

- the mechanism's **definition** — what counts as it and what does not;
- **where it was found** — the hits (`h01`, …) with the lines that matched,
  and under each hit what it is compiled under, if anything;
- **the switches the program found** (`s1`, …) — options a user can set that
  gate those hits or are named on them. For each: where it is declared and
  its state in the evaluated baseline (`on`, `off` or `unknown`), with the
  line that state comes from.

The states are looked up, not guessed. Take them as given.

## The three answers

**1. `switch`** — what turns *this mechanism* off, or leaves it out of the
kernel:

- the id of a listed switch (`s2`) when that option controls the mechanism as
  defined: with it changed, the mechanism is gone or inactive;
- the id of a hit (`h05`) when the hit's own lines show a run-time setting
  that turns the mechanism off (a sysctl, a boot or command-line option, a
  tunable) and no listed switch does;
- `null` when neither exists.

A listed switch is not automatically the answer. Many options gate a file for
reasons that have nothing to do with the mechanism: the subsystem the file
belongs to, a driver, a debugging aid, an unrelated feature the same file also
implements. Choose a switch only if it controls the mechanism in the
definition. If several do, choose the one that names the mechanism most
directly; among equals, the lowest id.

An option that only selects between variants of the mechanism, all of which
meet the definition, is not a switch for it.

**2. `active`** — only when you gave a switch: is the mechanism on in the
evaluated baseline, given the state shown?

- For a listed switch, read its state and what the option means. Usually
  `on` means active. It means the opposite when the option's sense is
  negative (a name such as `NO_…`, `…_NONE`, `…_DISABLE`, `INSECURE`), or when
  the hits are compiled only when it is *not* set.
- For a hit showing a run-time setting, read the default the lines show and
  decide whether that default leaves the mechanism on.
- If the state is `unknown` and the lines do not settle it, answer `false`.

`null` when `switch` is `null`.

**3. `opt_in`** — `true` only when a hit shows that the mechanism, even built
in and switched on, protects only what explicitly asks for it: a process must
make a call to enable it for itself, an administrator must load a policy or
rule, or each call site must pass a flag. The hit must show that interface.
`false` otherwise, including when you merely suspect it.

**`gap`** — `none`, or `switch-not-shown` if you believe a switch exists that
the packet does not show, or `state-not-shown` if the state you needed was
`unknown`.

```json
{"id": "D-C1a.1", "switch": "s1", "active": true, "opt_in": false, "gap": "none"}
```

```json
{"id": "D-C1b.3", "switch": null, "active": null, "opt_in": false, "gap": "none"}
```

```json
{"id": "D-C3d.1", "switch": "h04", "active": false, "opt_in": false, "gap": "none"}
```

## Submitting

Write one JSON array with one object per packet, in the order you were given
them, to the answers file named in your task, and run the submit command given
there. It checks every answer; fix what it reports and submit again until it
prints `ok`.
