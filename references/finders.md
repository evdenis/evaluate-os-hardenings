# Finders

A probe finds what its patterns match. A mechanism implemented under names no
pattern knows is missed, and so is the option that controls it. A **finder** is
a subagent that reads the tree. For every part of a mechanism's definition it
reports the lines where the part is implemented and the lines that show what
controls it. It gives no verdict and no score.

The program checks every reported line against the tree. `find apply` then
collects the run again with those lines as fixed hits (`f01`, `f02`, … in a
packet, marked `found`). The arbiters judge them like any other hit, from the
packet alone.

A run has two rounds.

- **First round**, before the votes. Two independent finders, `f1` and `f2`,
  each read every mechanism the search matched anything for: the ones that go
  to the vote, and the ones settled as absent only because every match lies
  outside the evaluated target. A mechanism nothing matched for is not read.
- **Second look**, after the votes. One more finder, `s1`, reads every
  mechanism of the first round that the run settled as absent. Its task lists
  the lines already reported and says the arbiters did not find the mechanism
  in them. The trigger is the run's own outcome and the finder sees the run's
  own lines, so two runs of one tree still share nothing.

What a finder is given is computed when its round starts and then frozen under
`runs/<id>/find/<label>/`: the mechanisms, the batches of up to three, and the
task text of each mechanism. An answer is tied to that text and to the
instructions (`references/finder-brief.md`, and `finder-brief-second.md` for
the second look): change either and the answer is void.

## Orchestrator

You launch finders and wait. You do not write, extend or explain their task.

1. `$EVALOS find prompts <label> --run <id> --out runs/<id>/find-prompts.json`
   writes the launch list: one `prompt` line per finder and batch still owed.
   The first call starts the first round; pass `--tree <path>` to it when the
   tree is not `sources/<label>`. The run must have been collected without
   `--found`.
2. Start one subagent per entry, all in the same message, each with
   - `model: "sonnet"`, `effort: "high"`,
   - the entry's `prompt` as the whole prompt, unchanged.
   The prompt tells the finder to run a command; that command prints its task.
3. When they have all returned, `$EVALOS find status <label> --run <id>`.
   Anything still pending means a finder stopped early: run step 1 again (it
   lists only what is pending) and launch those entries.
4. `$EVALOS find apply <label> --run <id>` writes the found file from the
   answers and collects the run again with it. It prints which packets changed.
   A packet the lines do not touch keeps its bytes and any answers given on it.
5. Check that the finders left the tree as it was: `git -C <tree> status
   --short` prints nothing. Remove what one left behind; never commit it.

Then the votes (`references/adjudication.md`) and `decide reconcile`.

For the second look:

1. `$EVALOS find second <label> --run <id>` names the mechanisms the run
   settled as absent. It refuses while votes are missing. With no such
   mechanism there is nothing more to do.
2. Steps 1 to 5 above again: `find prompts` now lists the batches of `s1`.
3. `$EVALOS decide status <label> --run <id>` shows as pending exactly the
   packets the new lines changed. Vote on them as before, presence first, and
   run `decide reconcile` again. When the second look found no new line,
   `find apply` says so and nothing is pending.

Never tell a finder what another finder reported, how the arbiters voted, or
what you expect, beyond what its task prints. Never launch two finders in one
subagent. A cold repeat uses a new run id and new finders: do not copy
answers between runs.

## What the program checks

`find submit` stores a batch whole or not at all. It rejects:

- an answer that does not list every part of the definition, in order;
- a cited line that is not in the tree, or does not contain the quoted text;
- a path that is not spelled as the tree spells it;
- more than three lines, or three control lines, for one part;
- in a second look, a line the task lists as already reported.

A line cited in a baseline configuration kept outside the tree is checked but
does not become a hit: a packet shows the tree.

A packet shows at most six found files, taken part by part. Where a second
look's file would not fit, an earlier found file gives way: the arbiters have
already judged those.

## What it costs

A finder's cost grows with what it reads, unlike an arbiter's. Measured on
three BSD kernels with Sonnet at effort high: about 65,000 tokens per finder
and batch of three mechanisms, so about 2.7 million for the first round of a
kernel with sixty mechanisms to read, and about 0.4 million for a second look
at twenty. The votes of the same run cost about 2.5 million. Tell the user the
estimate before launching, and report the actual totals.

## Limits

- A found line is evidence, not a verdict. The arbiters may reject it.
- A mechanism the search matched nothing for is settled as absent unread.
- Two finders miss things. The second look recovers some of it; a mechanism
  both rounds miss is scored absent.
