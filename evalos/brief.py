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

BRIEF_FILE = SKILL_ROOT / "references" / "arbiter-brief.md"


def brief_sha256() -> str:
    """Hash of the arbiters' instructions; an answer is tied to the text it was given."""
    return hashlib.sha256(BRIEF_FILE.read_bytes()).hexdigest()


def brief_dir(run_root: Path, os_id: str) -> Path:
    return run_root / "briefs" / os_id


def answers_path(run_root: Path, os_id: str, slot: str, batch: int) -> Path:
    return run_root / "answers" / os_id / f"{slot}-b{batch:02d}.json"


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
        lines.append(
            f"- **{hit['hid']}** [{hit['role']}; {hit['tier']}, {where}] `{hit['path']}` "
            f"(score {hit['score']}; probes: {', '.join(hit['probes'])})"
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


def render(pkt: dict) -> str:
    """Render a packet as the text an arbiter reads."""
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
        files = "\n".join(f"- {brief_dir(run_root, os_id) / (m + '.md')}" for m in wanted)
        task = (
            f"You are an independent arbiter scoring kernel hardening mechanisms from fixed "
            f"evidence. Read the instructions in {BRIEF_FILE} first and follow them exactly.\n\n"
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
