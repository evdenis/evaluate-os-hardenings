# Second look

This comes on top of the finder brief, which you read first and which applies
in full. It changes one thing: where you look and what you report.

Other finders have already reported on each mechanism in your task. The task
lists the lines they pointed at, or says that they pointed at none.
Independent arbiters then saw those lines, next to what a text search
matched, and judged that the mechanism, as its definition states it, is not
shown.

That happens for one of two reasons. Either the kernel does not have the
mechanism, and any listed lines are the nearest thing the finders came
across. Or the kernel has it somewhere they did not look, and the listed
lines are a neighbour of it: the same idea applied to a different object than
the definition names, the same idea in another part of the system than the
kernel, or a feature that shares little with the mechanism but a name.

Your job is to tell the two apart, by looking where the earlier finders did
not.

- Read the definition again, word by word. Where lines are listed, say to
  yourself what they lack. Search for that: by what the code has to do, not
  by the names the listed lines or the starting points use.
- Look in the kinds of place the listed lines and starting points are not
  from: architecture-specific code as well as generic code, build files as
  well as source, the boot path as well as what runs later.
- Report a part as found only when your lines show the thing the definition
  names. Where lines are listed, yours must be closer to the definition than
  they are: not one more neighbour of the mechanism.
- Do not report a listed line again, and do not report another line of the
  same function that shows nothing new. The submit command rejects a listed
  line.
- A line marked `NOT in target` is outside the evaluated kernel: code for
  another architecture, or user programs and libraries shipped in the same
  tree. Do not report such code.
- A part for which you find nothing of that kind is `"found": false` with
  empty lists. That is the expected answer for most mechanisms sent for a
  second look. Do not stretch a definition to have something to report.

Say in `note` where you looked.
