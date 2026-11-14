"""What an arbiter is given: a rendered packet per mechanism and a fixed prompt.

The orchestrating model writes nothing of what an arbiter reads. ``prompts``
returns, for a vote, one prompt per batch; each names the instruction file, the
rendered packets of that batch, where to write the answers and the command that
submits them. Rendering is a pure function of the packet.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import decide
from .workspace import SKILL_ROOT

BRIEF_FILES = {
    "presence": SKILL_ROOT / "references" / "arbiter-brief.md",
    "default": SKILL_ROOT / "references" / "arbiter-brief-default.md",
}


def brief_sha256(kind: str = "presence") -> str:
    """Hash of the arbiters' instructions; an answer is tied to the text it was given."""
    return hashlib.sha256(BRIEF_FILES[kind].read_bytes()).hexdigest()


def brief_hashes() -> dict[str, str]:
    return {kind: brief_sha256(kind) for kind in BRIEF_FILES}


def brief_dir(run_root: Path, os_id: str) -> Path:
    return run_root / "briefs" / os_id


def answers_path(run_root: Path, os_id: str, slot: str, batch: int) -> Path:
    return run_root / "answers" / os_id / f"{slot}-b{batch:02d}.json"


def _for_parts(hit: dict) -> str:
    """Which parts of the definition a found line was pointed at for, if said."""
    parts = hit.get("parts") or []
    if not parts:
        return ""
    return (
        f", for part {parts[0]}" if len(parts) == 1 else f", for parts {', '.join(map(str, parts))}"
    )


def _evidence(pkt: dict) -> list[str]:
    lines = [
        "## Probes run",
        "",
        "| probe | kind | role | spec | files | hits | hits in target |",
        "|---|---|---|---|---|---|---|",
    ]
    for probe in pkt["probes"]:
        lines.append(
            f"| {probe['id']} | {probe['kind']} | {probe['role']} | {probe['spec']} | "
            f"{probe['files']} | {probe['hits']} | {probe['hits_in_target']} |"
            + (f" error: {probe['error']}" if probe.get("error") else "")
        )
    lines += ["", "## Hits", ""]
    if not pkt["hits"]:
        lines.append("None.")
    for hit in pkt["hits"]:
        where = "in target" if hit["in_target"] else "NOT in target"
        origin = (
            "pointed at by a reader of the tree" + _for_parts(hit)
            if hit["role"] == "found"
            else f"score {hit['score']}; probes: {', '.join(hit['probes'])}"
        )
        lines.append(
            f"- **{hit['hid']}** [{hit['role']}; {hit['tier']}, {where}] `{hit['path']}` ({origin})"
        )
        for number, text in hit["lines"]:
            lines.append(f"    - L{number}: `{text}`")
    if pkt.get("excerpts"):
        lines += ["", "## Source excerpts", ""]
        for excerpt in pkt["excerpts"]:
            for span in excerpt["spans"]:
                end = span["start"] + len(span["lines"]) - 1
                lines.append(
                    f"### {excerpt['hid']} `{excerpt['path']}` lines {span['start']}-{end}"
                )
                lines += ["", "```", *span["lines"], "```", ""]
    return lines


def _target_line(pkt: dict) -> str:
    target = pkt["target"]
    return (
        f"- evaluated target: {target['arch']} ({target['class']}); hardware: "
        f"{', '.join(target['hw'])}; baseline paths: {', '.join(target['baseline']) or '-'}"
    )


def _render_default(pkt: dict) -> str:
    mech = pkt["mechanism"]
    baseline = pkt["target"]["baseline_config"]
    lines = [
        f"# {pkt['key']['id']} — default state of: {mech['name']}",
        "",
        f"- definition: {mech['definition']}",
        _target_line(pkt),
        "- baseline configuration: "
        + (
            ", ".join(f"{item['path']} ({item['kind']})" for item in baseline)
            or "none given; each option's declared default applies"
        ),
        "",
        "## Where the mechanism was found",
        "",
    ]
    for hit in pkt["hits"]:
        lines.append(f"- **{hit['hid']}** [{hit['role']}{_for_parts(hit)}] `{hit['path']}`")
        for number, text in hit["lines"]:
            lines.append(f"    - L{number}: `{text}`")
        for item in hit["compiled"]:
            kind = "" if item["settable"] else " (internal symbol, not a user switch)"
            lines.append(
                f"    - compiled only when `{item['option']}` is {item['when']}{kind}; "
                f"in the baseline it is {item['state']} ({item['via']})"
            )
    lines += ["", "## Build options the program found", ""]
    if not pkt["switches"]:
        lines.append("None: no user-settable option gates these hits or is named on them.")
    for item in pkt["switches"]:
        relation = []
        if item["gates"]:
            relation.append(
                "gates "
                + ", ".join(f"{gate['hid']} (when {gate['when']})" for gate in item["gates"])
            )
        if item["named_in"]:
            relation.append("named in " + ", ".join(item["named_in"]))
        declared = (
            f"declared at {item['declared']}" if item["declared"] else "not declared in a list"
        )
        lines.append(
            f"- **{item['sid']}** `{item['name']}` — {item['text']}; {declared}; "
            f"**in the baseline: {item['state']}** ({item['why']}); " + "; ".join(relation)
        )
    lines += ["", "## Run-time settings declared in these files", ""]
    if not pkt["settings"]:
        lines.append("None found.")
    for item in pkt["settings"]:
        initial = (
            f"initial value: {item['initial']}" if item["initial"] else "initial value not shown"
        )
        lines.append(
            f"- **{item['rid']}** {item['kind']} `{item['name']}` at `{item['path']}`:"
            f"{item['line']} (file of {item['hid']}) — `{item['text']}`; {initial}"
        )
    return "\n".join(lines).rstrip() + "\n"


def render(pkt: dict) -> str:
    """Render a packet as the text an arbiter reads."""
    if pkt["kind"] == "default":
        return _render_default(pkt)
    if pkt["kind"] == "fact":
        fact = pkt["fact"]
        lines = [
            f"# {pkt['key']['id']} — fact: {fact['name']}",
            "",
            f"- question: {fact['question']}",
            f"- answer `no` when: {fact['absent_when']}",
            _target_line(pkt),
            "",
        ]
    else:
        mech = pkt["mechanism"]
        proposal = pkt["proposals"]["presence"]
        lines = [
            f"# {pkt['key']['id']} — mechanism: {mech['name']}",
            "",
            f"- definition: {mech['definition']}",
            f"- category: {mech['category']}",
            f"- addresses: {mech.get('vulnerability_class') or '-'}",
            f"- depends on: {', '.join(mech['dependencies']) or '-'}",
            f"- accepted functional equivalents: {'; '.join(mech['equivalents']) or '-'}",
            _target_line(pkt),
            f"- rule proposal: {proposal['value']} ({proposal['rule']})",
            "",
        ]
    return "\n".join([*lines, *_evidence(pkt)]).rstrip() + "\n"


def write_briefs(run_root: Path, os_id: str, packets: dict[str, dict]) -> dict[str, int]:
    """Write the rendered packet of every fact and mechanism that needs answers."""
    out_dir = brief_dir(run_root, os_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    sizes = {}
    for item, pkt in packets.items():
        if not decide.needs_decision(pkt):
            continue
        text = render(pkt)
        (out_dir / f"{item}.md").write_text(text, encoding="utf-8")
        sizes[item] = len(text.encode("utf-8"))
    return sizes


def prompts(
    run_root: Path,
    os_id: str,
    run_id: str,
    packets: dict[str, dict],
    slot: str,
    evalos_command: str,
    only_pending: bool = True,
) -> list[dict]:
    """One prompt per batch for a vote. Batches are the same for every vote."""
    sizes = write_briefs(run_root, os_id, packets)
    todo = set(decide.pending(run_root, os_id, packets, (slot,))[slot])
    out = []
    for index, batch in enumerate(decide.batches(packets, sizes), start=1):
        wanted = [m for m in batch if m in todo] if only_pending else batch
        if not wanted:
            continue
        answers = answers_path(run_root, os_id, slot, index)
        instructions = BRIEF_FILES[decide.batch_kind(packets[batch[0]])]
        files = "\n".join(f"- {brief_dir(run_root, os_id) / (m + '.md')}" for m in wanted)
        task = (
            f"You are an independent arbiter scoring kernel hardening mechanisms from fixed "
            f"evidence. Read the instructions in {instructions} first and follow them exactly.\n\n"
            f"Then read these {len(wanted)} evidence packets:\n{files}\n\n"
            f"Use nothing else: no other files, no source tree, no web, no memory of this "
            f"system.\n\n"
            f"Write your answers as one JSON array (one object per packet, in the order "
            f"above) to:\n{answers}\n\n"
            f"Then submit them:\n"
            f"{evalos_command} decide submit {os_id} --run {run_id} --vote {slot} "
            f"--file {answers}\n\n"
            f"Fix every problem the command reports, rewrite the file and submit again until "
            f"it prints `ok`. Then reply with the single word `done`."
        )
        # What the orchestrator passes on is one fixed line; the task text
        # itself is printed to the arbiter by the program.
        prompt = (
            f"Run this command from the directory {Path.cwd()} and do exactly what its output "
            f"says, nothing more: {evalos_command} decide task {os_id} --run {run_id} "
            f"--vote {slot} --batch {index}"
        )
        out.append(
            {"vote": slot, "batch": index, "mechanisms": wanted, "prompt": prompt, "task": task}
        )
    return out


def dump_prompts(items: list[dict]) -> str:
    """The launch list: one line per arbiter, without the task text."""
    slim = [{key: value for key, value in item.items() if key != "task"} for item in items]
    return json.dumps(slim, indent=1, ensure_ascii=False)
