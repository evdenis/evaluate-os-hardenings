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

A packet has four parts:

- the mechanism's **definition** — what counts as it and what does not;
- **where it was found** — the hits with the lines that matched, and under
  each hit what it is compiled under, if anything. `h01`, … are search
  matches; `k01`, … are places where options are declared; `f01`, … are lines
  that a reader of the tree pointed at, which are evidence like the others
  and not a verdict. One may say which part of the definition it was pointed
  at for; check that against its lines before you rely on it;
- **build options** the program found (`s1`, …) — options a user can set that
  gate those hits or are named on them. For each: where it is declared and
  its state in the evaluated baseline (`on`, `off` or `unknown`), with the
  line that state comes from. An option can be the line that includes a whole
  subsystem in the kernel; it is then shown as that line (`pseudo-device …`,
  `file-system …`);
- **run-time settings** declared in the same files (`r1`, …) — sysctls,
  tunables, boot or command-line parameters — with the declaration and, where
  the file shows it, the initial value.

The states and initial values are looked up, not guessed. Take them as given.

## Which part you answer for

Some definitions list **parts, in order**. A kernel can have more than one of
them, each switched in its own way. Answer for one part only: the first part
in the definition's order that the hits show in the evaluated target. Both
answers below are about that part. A switch that belongs to a later part is
not the answer while an earlier part is shown, however prominent it is.
Something the definition sets aside under "Not this" is never a part.

## The two answers

**1. `switch`** — what turns *this mechanism* off, or leaves it out of the
kernel:

- the id of a build option (`s2`) when that option controls the mechanism as
  defined: with it changed, the mechanism is gone or inactive;
- the id of a run-time setting (`r1`) when that setting turns the mechanism on
  or off;
- the id of a hit (`h05`, `k02`) only when the hit's own lines show such a
  switch and nothing listed does;
- `null` when none exists.

A listed option or setting is not automatically the answer. Many options gate
a file for reasons that have nothing to do with the mechanism: a subsystem or
a driver that only uses the mechanism or that the search happened to match, a
debugging aid, an unrelated feature the same file also implements; and a file
declares many settings. Choose one only if it controls the mechanism in the
definition.

**The option of a whole subsystem** — the line or option that includes a
pseudo-device, a file system, a driver or a module in the kernel — is the
mechanism's switch in one case: the mechanism, in the part you answer for,
exists only inside that subsystem, so a kernel built without the subsystem
does not have it. Calls into the subsystem from other code do not change
that. When the mechanism also exists outside the subsystem, the subsystem's
option is not its switch.

If several listed options or settings control the mechanism:

1. when they switch separate instances of the mechanism — it is implemented
   in two subsystems, each with an option of its own — the mechanism is on if
   any instance is: set aside those that leave it inactive while another
   leaves it active;
2. prefer the one whose name or description names the mechanism most
   directly: an option of the mechanism's own before the option of the
   subsystem it lives in;
3. between a build option and a run-time setting for the same mechanism,
   prefer the build option if it is `off` (the mechanism is not built), and
   the run-time setting otherwise (it decides whether what is built runs);
4. among equals, the lowest id.

An option that only selects between variants of the mechanism, all of which
meet the definition, is not a switch for it. A setting that only tunes a
size, a count or a rate of the mechanism is not a switch either.

**When the mechanism is itself a limit** — the part you answer for is a cap,
a quota or a budget on processor time, memory or objects, applied per thread,
process, user or group — its code may have no switch at all, yet it binds
only once the limit has a value. The default value is then its state:

- answer with what shows that default: a listed setting, or else the id of
  the hit whose lines give the value a thread or process starts with;
- under `active`, say whether that default is a real bound: `true` for a
  finite default, `false` when it is unlimited, infinite, or left for an
  administrator or the program to set;
- if nothing shows the default, give the hit where the limit is enforced and
  answer `false`, with gap `state-not-shown`.

A listed build option that leaves the limit's code out and is `off` still
comes first.

**2. `active`** — only when you gave a switch: is the mechanism on in the
evaluated baseline?

- For a build option, read its state and what the option means. Usually
  `on` means active. It means the opposite when the option's sense is
  negative (a name such as `NO_…`, `…_NONE`, `…_DISABLE`, `INSECURE`), or when
  the hits are compiled only when it is *not* set.
- For a run-time setting, read the initial value and what the setting means:
  is the mechanism on with that value? A setting whose name says "disable"
  and whose value is zero leaves the mechanism on.
- If the state is `unknown`, or the initial value is not shown, and the lines
  do not settle it, answer `false`.

`null` when `switch` is `null`.

**`gap`** — `none`, or `switch-not-shown` if you believe a switch exists that
the packet does not show, or `state-not-shown` if the state or initial value
you needed was missing.

```json
{"id": "D-C1a.1", "switch": "s1", "active": true, "gap": "none"}
```

```json
{"id": "D-C1b.3", "switch": null, "active": null, "gap": "none"}
```

```json
{"id": "D-C3d.1", "switch": "r2", "active": false, "gap": "none"}
```

## Submitting

Write one JSON array with one object per packet, in the order you were given
them, to the answers file named in your task, and run the submit command given
there. It checks every answer; fix what it reports and submit again until it
prints `ok`.
