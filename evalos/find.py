"""Finders: readers of the tree that point at lines, and the rounds they work in.

A probe finds what its patterns match. A mechanism implemented under names no
pattern knows is missed, and so is the option that controls it. A *finder* is a
model that reads the tree: for every part of a mechanism's definition it
reports the lines where the part is implemented and the lines that show what
controls it. It gives no verdict and no score. Its lines are checked against
the tree and become fixed hits of the packets the arbiters judge (the found
file of ``collect``).

A run has two rounds.

first    Every mechanism the search matched anything for is read by two
         independent finders (``f1``, ``f2``), who start from those matches.
second   After the votes, one more finder (``s1``) reads every mechanism of
         the first round that the run settled as absent. It is told which
         lines were already reported and that the arbiters did not find the
         mechanism in them. The trigger is the run's own outcome and the
         finder sees the run's own lines, so two runs of one tree still share
         nothing.

What a finder is given is computed when its round starts and then frozen: the
mechanisms, the batches, and for each mechanism the text of its task. An
answer names that text and the instructions it was given under by hash and
applies only while both are unchanged.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import decide, history, packet, rules
from .pipeline import FOUND_SCHEMA
from .workspace import SKILL_ROOT

ROUND_SCHEMA = "evalos.find-round/1"
ANSWER_SCHEMA = "evalos.find-answer/1"
FIRST, SECOND = 1, 2
# The rule that settles a mechanism as absent because every match of the
# search lies outside the evaluated target (``rules.propose_presence``).
OUT_OF_TARGET = "R-P0-OOT"
FINDERS = {FIRST: ("f1", "f2"), SECOND: ("s1",)}
SLOTS = (*FINDERS[FIRST], *FINDERS[SECOND])
# A finder's cost grows with what it has to read, unlike an arbiter's: a few
# mechanisms of one tree per finder.
BATCH = 3
MAX_LINES = 3
NOTE_CHARS = 600
QUOTE_CHARS = 8
BRIEF = SKILL_ROOT / "references" / "finder-brief.md"
BRIEF_SECOND = SKILL_ROOT / "references" / "finder-brief-second.md"
BRIEF_FILES = {FIRST: (BRIEF,), SECOND: (BRIEF, BRIEF_SECOND)}


def find_dir(run_root: Path, os_id: str) -> Path:
    return run_root / "find" / os_id


def round_path(run_root: Path, os_id: str, number: int) -> Path:
    return find_dir(run_root, os_id) / f"round{number}.json"


def task_path(run_root: Path, os_id: str, number: int, mechanism: str) -> Path:
    return find_dir(run_root, os_id) / f"tasks{number}" / f"{mechanism}.md"


def draft_path(run_root: Path, os_id: str, finder: str, batch: int) -> Path:
    return find_dir(run_root, os_id) / "drafts" / f"{finder}-b{batch:02d}.json"


def answer_path(run_root: Path, os_id: str, finder: str, mechanism: str) -> Path:
    return find_dir(run_root, os_id) / "answers" / finder / f"{mechanism}.json"


def found_path(run_root: Path, os_id: str, number: int) -> Path:
    return find_dir(run_root, os_id) / f"found-{number}.json"


def round_of(finder: str) -> int:
    for number, names in FINDERS.items():
        if finder in names:
            return number
    raise SystemExit(f"finder must be one of {', '.join(SLOTS)}")


def _sha256(data: bytes | str) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def brief_hashes(number: int) -> list[str]:
    """Hashes of a round's instructions; an answer is tied to the text it was given."""
    return [_sha256(path.read_bytes()) for path in BRIEF_FILES[number]]


def load_round(run_root: Path, os_id: str, number: int) -> dict | None:
    path = round_path(run_root, os_id, number)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def require_round(run_root: Path, os_id: str, number: int) -> dict:
    data = load_round(run_root, os_id, number)
    if data is None:
        hint = "evalos find prompts" if number == FIRST else "evalos find second"
        raise SystemExit(f"finder round {number} of this run has not started; run `{hint}`")
    return data


# ---------------------------------------------------------------------------
# What a finder is given
# ---------------------------------------------------------------------------


def part_count(definition: str) -> int:
    """How many parts a definition lists; one when it lists none."""
    if "Parts, in order:" not in definition:
        return 1
    numbers = [int(n) for n in re.findall(r"\((\d)\)", definition.split("Parts, in order:", 1)[1])]
    return max(numbers) if numbers else 1


def split(rows: list[str]) -> list[list[str]]:
    """Fixed batches of at most ``BATCH`` mechanisms, as even as they come."""
    if not rows:
        return []
    count = -(-len(rows) // BATCH)
    size, extra = divmod(len(rows), count)
    out, start = [], 0
    for index in range(count):
        end = start + size + (1 if index < extra else 0)
        out.append(rows[start:end])
        start = end
    return out


def baseline_files(tree: Path, manifest: dict) -> list[dict]:
    """The run's baseline configuration files, as a finder is told to name them.

    A file of the tree goes by its path in the tree; one kept elsewhere by its
    full path. Lines cited in the latter are checked but cannot become hits:
    a packet shows the tree.
    """
    out = []
    for pin in manifest["pins"]["baseline_config"]:
        item = pin["path"]
        path = next(
            (base / item for base in (tree, Path.cwd(), SKILL_ROOT) if (base / item).is_file()),
            None,
        )
        if path is None or _sha256(path.read_bytes()) != pin["sha256"]:
            raise SystemExit(
                f"baseline configuration {item} is not the file this run was collected with"
            )
        inside = not os.path.isabs(item) and (tree / item).is_file()
        out.append(
            {
                "name": item if inside else str(path.resolve()),
                "kind": pin["kind"],
                "file": str(path.resolve()),
                "in_tree": inside,
            }
        )
    return out


def render(
    pkt: dict,
    default: dict,
    tree: Path,
    baseline: list[dict],
    reported: list[dict] | None = None,
) -> str:
    """One mechanism of a finder's task: a pure function of its two packets.

    ``reported`` is given for a second look: the lines the first finders
    pointed at, which the arbiters judged not to show the mechanism.
    """
    info, target = pkt["mechanism"], pkt["target"]
    count = part_count(info["definition"])
    lines = [
        f"# {pkt['key']['id']} — {info['name']}",
        "",
        f"- definition: {info['definition']}",
        f"- parts to report: {count}" + ("" if count > 1 else " (the definition itself)"),
        f"- accepted functional equivalents: {'; '.join(info['equivalents']) or '-'}",
        "",
        "## Target",
        "",
        f"- source tree (read-only): {tree}",
        f"- architecture: {target['arch']} ({target['class']}); "
        f"hardware: {', '.join(target['hw'])}",
        f"- board or SoC paths: {', '.join(target['baseline']) or '-'}",
        "- baseline configuration: "
        + (
            "; ".join(f"`{item['name']}` ({item['kind']})" for item in baseline)
            or "none given; each option's declared default applies"
        ),
        "",
    ]
    if reported is not None:
        where = {hit["path"]: hit["in_target"] for hit in pkt["hits"]}
        lines += ["## Already reported, and judged not to show the mechanism", ""]
        if not reported:
            lines.append("The earlier finders pointed at no line for this mechanism.")
        for cite in reported:
            marks = [f"for part {cite['part']}"] if cite.get("part") else []
            marks += ["as what controls it"] if cite.get("control") else []
            marks += ["NOT in target"] if where.get(cite["path"]) is False else []
            lines.append(
                f"- `{cite['path']}`:{cite['line']} — `{cite.get('text', '')}` ({'; '.join(marks)})"
            )
        lines.append("")
    # The search hits are the starting points; found lines are listed above.
    hits = [hit for hit in pkt["hits"] if hit["role"] != packet.FOUND]
    lines += ["## Starting points: what a text search matched", ""]
    if not hits:
        lines.append("Nothing.")
    for hit in hits:
        place = "in target" if hit["in_target"] else "NOT in target"
        lines.append(f"- `{hit['path']}` [{place}]")
        for number, text in hit["lines"]:
            lines.append(f"    - L{number}: `{text}`")
    lines += ["", "## Starting points: build options a program found around those matches", ""]
    if not default["switches"]:
        lines.append("None.")
    for item in default["switches"]:
        declared = (
            f"declared at {item['declared']}" if item["declared"] else "declaration not found"
        )
        lines.append(
            f"- `{item['name']}` — {item['text']}; {declared}; in the baseline: "
            f"{item['state']} ({item['why']})"
        )
    lines += ["", "## Starting points: run-time settings declared in those files", ""]
    if not default["settings"]:
        lines.append("None found.")
    for item in default["settings"]:
        lines.append(
            f"- {item['kind']} `{item['name']}` at `{item['path']}`:{item['line']} — "
            f"`{item['text']}`"
        )
    return "\n".join(lines).rstrip() + "\n"


def _freeze(
    run_root: Path,
    os_id: str,
    number: int,
    tree: Path,
    manifest: dict,
    items: dict[str, dict],
    rows: list[str],
    reported: dict[str, list[dict]] | None = None,
    extra: dict | None = None,
) -> dict:
    """Write a round's tasks and its record; nothing of it changes afterwards."""
    if history.run_git(tree, "rev-parse", "HEAD").strip() != manifest["pins"]["repo"]["ref"]:
        raise SystemExit(f"{tree} is not at the commit this run was collected from")
    baseline = baseline_files(tree, manifest)
    tasks: dict[str, str] = {}
    parts: dict[str, int] = {}
    for mechanism in rows:
        pkt = items[mechanism]
        text = render(
            pkt,
            # A mechanism settled by rule has no default-state packet: nothing
            # was looked up around its matches.
            items.get(decide.DEFAULT_PREFIX + mechanism, {"switches": [], "settings": []}),
            tree,
            baseline,
            None if reported is None else reported.get(mechanism, []),
        )
        path = task_path(run_root, os_id, number, mechanism)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        tasks[mechanism] = _sha256(text)
        parts[mechanism] = part_count(pkt["mechanism"]["definition"])
    data = {
        "schema": ROUND_SCHEMA,
        "os": os_id,
        "round": number,
        "tree": str(tree),
        "repo": manifest["pins"]["repo"],
        "packets_sha256": manifest["packets_sha256"],
        "finders": list(FINDERS[number]),
        "rows": rows,
        "batches": split(rows),
        "parts": parts,
        "tasks": tasks,
        "baseline": baseline,
        **(extra or {}),
    }
    round_path(run_root, os_id, number).write_text(packet.canonical(data), encoding="utf-8")
    return data


def start_first(
    run_root: Path, os_id: str, tree: Path, manifest: dict, items: dict[str, dict]
) -> dict:
    """Start the first round: every mechanism the search matched anything for.

    That is every mechanism that goes to the vote, and every one settled as
    absent only because all its matches lie outside the evaluated target: the
    target's own implementation may go by names no pattern knows, and a line
    found in the target sends the mechanism to the vote. The tasks are made
    from packets collected without found lines, so that a finder starts from
    what the search matched and nothing else.
    """
    existing = load_round(run_root, os_id, FIRST)
    if existing is not None:
        return existing
    if manifest["pins"].get("found"):
        raise SystemExit(
            "this run was collected with found lines; finders start from a run collected "
            "without --found"
        )
    rows = [
        item
        for item, pkt in items.items()
        if pkt["kind"] == "mechanism"
        and (decide.needs_decision(pkt) or pkt["proposals"]["presence"]["rule"] == OUT_OF_TARGET)
    ]
    return _freeze(run_root, os_id, FIRST, tree.resolve(), manifest, items, rows)


def start_second(
    run_root: Path, os_id: str, manifest: dict, items: dict[str, dict], cells: dict[str, dict]
) -> dict:
    """Start the second look: mechanisms of the first round settled as absent.

    ``cells`` are the settled cells of the run as it stands, with the first
    round's lines in its packets and every vote in. The choice does not depend
    on what the first finders happened to report, so two runs of one tree send
    nearly the same mechanisms.
    """
    existing = load_round(run_root, os_id, SECOND)
    if existing is not None:
        return existing
    first = require_round(run_root, os_id, FIRST)
    base = found_path(run_root, os_id, FIRST)
    pinned = (manifest["pins"].get("found") or {}).get("sha256")
    if not base.is_file() or pinned != _sha256(base.read_bytes()):
        raise SystemExit(
            "the packets do not carry the first round's lines; run `evalos find apply`, then "
            "the votes, before a second look"
        )
    reported = json.loads(base.read_text(encoding="utf-8"))["mechanisms"]
    rows = [m for m in first["rows"] if cells.get(m, {}).get("presence") == rules.ABSENT]
    extra = {
        "second_look_of": {
            "found_sha256": pinned,
            "present_votes": {m: cells[m].get("present_votes") for m in rows},
        },
        "reported": {
            m: sorted({(cite["path"], cite["line"]) for cite in reported.get(m, [])}) for m in rows
        },
    }
    return _freeze(
        run_root, os_id, SECOND, Path(first["tree"]), manifest, items, rows, reported, extra
    )


def task(
    run_root: Path, os_id: str, run_id: str, finder: str, batch: int, evalos_command: str
) -> str | None:
    """The text one finder is given for one batch; ``None`` when it is answered."""
    number = round_of(finder)
    data = require_round(run_root, os_id, number)
    mechanisms = _batch(data, finder, batch)
    if all(usable(run_root, os_id, data, finder, m) for m in mechanisms):
        return None
    bodies = []
    for mechanism in mechanisms:
        text = task_path(run_root, os_id, number, mechanism).read_text(encoding="utf-8")
        if _sha256(text) != data["tasks"][mechanism]:
            raise SystemExit(f"the task of {mechanism} was changed after the round started")
        bodies.append(text)
    draft = draft_path(run_root, os_id, finder, batch)
    draft.parent.mkdir(parents=True, exist_ok=True)
    ids = ", ".join(f'"{mechanism}"' for mechanism in mechanisms)
    read = (
        f"Read the instructions in {BRIEF} first and follow them exactly."
        if number == FIRST
        else f"Read the instructions in {BRIEF} first, then those in {BRIEF_SECOND}, and follow "
        "both exactly."
    )
    return (
        "You are an independent finder pointing at the lines where kernel hardening mechanisms "
        f"are implemented and controlled in one source tree. {read}\n\n"
        "Use the source tree and the baseline configuration files named below, and nothing "
        "else: no web, no other file or directory, no memory of this system.\n\n"
        f"You have {len(mechanisms)} mechanism(s) of the same tree:\n\n" + "\n".join(bodies) + "\n"
        "Write your answers as one JSON array (one object per mechanism, ids in this order: "
        f"{ids}) to:\n{draft}\n\n"
        "Then submit them:\n"
        f"{evalos_command} find submit {os_id} --run {run_id} --finder {finder} "
        f"--batch {batch} --file {draft}\n\n"
        "Fix every problem the command reports, rewrite the file and submit again until it "
        "prints `ok`. Then reply with the single word `done`."
    )


def _batch(data: dict, finder: str, batch: int) -> list[str]:
    if not 1 <= batch <= len(data["batches"]):
        raise SystemExit(f"finder {finder} has batches 1 to {len(data['batches'])}")
    return data["batches"][batch - 1]


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------


def _norm(text: str) -> str:
    return " ".join(text.split())


def _check_cite(cite, tree: Path, extra: dict[str, Path], where: str, errors: list[str]) -> None:
    """A citation is evidence only if the tree says the same."""
    if not isinstance(cite, dict) or set(cite) != {"path", "line", "text"}:
        errors.append(f"{where}: a citation is an object with exactly path, line, text")
        return
    path, number, text = cite["path"], cite["line"], cite["text"]
    if not isinstance(path, str) or not isinstance(text, str) or type(number) is not int:
        errors.append(f"{where}: path and text are strings, line is an integer")
        return
    if path in extra:
        file = extra[path]
    else:
        # The path as the tree spells it: what a packet shows and tiers go by.
        if os.path.isabs(path) or os.path.normpath(path) != path or path.startswith(".."):
            errors.append(f"{where}: `{path}` is not a path inside the tree")
            return
        file = tree / path
    if not file.is_file():
        errors.append(f"{where}: no file `{path}` in the tree")
        return
    lines = file.read_bytes().decode("utf-8", "replace").splitlines()
    if not 1 <= number <= len(lines):
        errors.append(f"{where}: `{path}` has {len(lines)} lines, not a line {number}")
        return
    wanted, actual = _norm(text), _norm(lines[number - 1])
    if len(wanted) < QUOTE_CHARS and wanted != actual:
        errors.append(f"{where}: quote at least {QUOTE_CHARS} characters of the line, or all of it")
        return
    if not wanted or wanted not in actual:
        near = [
            index + 1
            for index in range(max(0, number - 40), min(len(lines), number + 40))
            if wanted and wanted in _norm(lines[index])
        ]
        hint = f"; that text is on line {near[0]}" if near else ""
        errors.append(
            f"{where}: line {number} of `{path}` is `{actual[:160]}`, which does not contain "
            f"your text{hint}"
        )


def validate(answer, mechanism: str, count: int, tree: Path, extra: dict[str, Path]) -> list[str]:
    """Every reason an answer cannot be stored."""
    errors: list[str] = []
    if not isinstance(answer, dict) or set(answer) != {"id", "parts", "note"}:
        return ["an answer is an object with exactly id, parts, note"]
    if answer["id"] != mechanism:
        errors.append(f"id must be {mechanism!r}")
    note = answer["note"]
    if not isinstance(note, str) or len(note) > NOTE_CHARS:
        errors.append(f"note: at most {NOTE_CHARS} characters")
    parts = answer["parts"]
    if not isinstance(parts, list) or [
        item.get("part") if isinstance(item, dict) else None for item in parts
    ] != list(range(1, count + 1)):
        return [*errors, f"parts must list parts 1 to {count} of the definition, in order"]
    for item in parts:
        where = f"part {item['part']}"
        if set(item) != {"part", "found", "lines", "control"}:
            errors.append(f"{where}: an object with exactly part, found, lines, control")
            continue
        if type(item["found"]) is not bool:
            errors.append(f"{where}: found is true or false")
            continue
        lines, control = item["lines"], item["control"]
        if not isinstance(lines, list) or not isinstance(control, list):
            errors.append(f"{where}: lines and control are lists")
            continue
        if len(lines) > MAX_LINES or len(control) > MAX_LINES:
            errors.append(f"{where}: at most {MAX_LINES} lines and {MAX_LINES} control lines")
        if item["found"] and not lines:
            errors.append(f"{where}: a part that is found needs at least one line")
        if not item["found"] and (lines or control):
            errors.append(f"{where}: a part that is not found has empty lists")
        for index, cite in enumerate(lines, start=1):
            _check_cite(cite, tree, extra, f"{where} line {index}", errors)
        for index, cite in enumerate(control, start=1):
            _check_cite(cite, tree, extra, f"{where} control {index}", errors)
    return errors


def submit(run_root: Path, os_id: str, finder: str, batch: int, answers) -> list[str]:
    """Check a finder's answers for one batch and store them, all or none."""
    number = round_of(finder)
    data = require_round(run_root, os_id, number)
    mechanisms = _batch(data, finder, batch)
    if not isinstance(answers, list) or len(answers) != len(mechanisms):
        return [
            f"the file holds one JSON array of {len(mechanisms)} object(s), in the task's order"
        ]
    tree = Path(data["tree"])
    extra = {item["name"]: Path(item["file"]) for item in data["baseline"]}
    errors: list[str] = []
    for mechanism, answer in zip(mechanisms, answers, strict=True):
        problems = validate(answer, mechanism, data["parts"][mechanism], tree, extra)
        if not problems and number == SECOND:
            listed = {tuple(pair) for pair in data["reported"].get(mechanism, [])}
            for item in answer["parts"]:
                for cite in (*item["lines"], *item["control"]):
                    if (cite["path"], cite["line"]) in listed:
                        problems.append(
                            f"part {item['part']}: `{cite['path']}`:{cite['line']} was already "
                            "reported; report only lines that are not in the task's list"
                        )
        errors += [f"{mechanism}: {problem}" for problem in problems]
    if errors:
        return errors
    briefs = brief_hashes(number)
    for mechanism, answer in zip(mechanisms, answers, strict=True):
        stored = {
            **answer,
            "schema": ANSWER_SCHEMA,
            "os": os_id,
            "finder": finder,
            "batch": batch,
            "task_sha256": data["tasks"][mechanism],
            "brief_sha256": briefs,
        }
        path = answer_path(run_root, os_id, finder, mechanism)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(packet.canonical(stored), encoding="utf-8")
    return []


def load_answer(run_root: Path, os_id: str, finder: str, mechanism: str) -> dict | None:
    path = answer_path(run_root, os_id, finder, mechanism)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def usable(run_root: Path, os_id: str, data: dict, finder: str, mechanism: str) -> bool:
    """An answer applies while its task and its instructions are what they were."""
    answer = load_answer(run_root, os_id, finder, mechanism)
    return (
        answer is not None
        and answer.get("task_sha256") == data["tasks"][mechanism]
        and answer.get("brief_sha256") == brief_hashes(data["round"])
    )


def pending(run_root: Path, os_id: str) -> list[tuple[str, int, list[str]]]:
    """The batches still owed, over the rounds that have started."""
    out = []
    for number in (FIRST, SECOND):
        data = load_round(run_root, os_id, number)
        if data is None:
            continue
        for finder in data["finders"]:
            for index, mechanisms in enumerate(data["batches"], start=1):
                if not all(usable(run_root, os_id, data, finder, m) for m in mechanisms):
                    out.append((finder, index, mechanisms))
    return out


def prompts(run_root: Path, os_id: str, run_id: str, evalos_command: str) -> list[dict]:
    """The launch list: one fixed line per finder and batch still owed.

    As for arbiters, the orchestrator passes on that line and nothing else;
    the task itself is printed to the finder by the program.
    """
    return [
        {
            "finder": finder,
            "batch": batch,
            "mechanisms": mechanisms,
            "prompt": (
                f"Run this command from the directory {Path.cwd()} and do exactly what its "
                f"output says, nothing more: {evalos_command} find task {os_id} --run {run_id} "
                f"--finder {finder} --batch {batch}"
            ),
        }
        for finder, batch, mechanisms in pending(run_root, os_id)
    ]


# ---------------------------------------------------------------------------
# The found file
# ---------------------------------------------------------------------------


def _cites(run_root: Path, os_id: str, data: dict) -> dict[str, list[dict]]:
    """The lines a round's finders reported, each with the part it was for.

    A line reported twice for one part is one line; it shows what controls
    the part if anybody reported it so.
    """
    outside = {item["name"] for item in data["baseline"] if not item["in_tree"]}
    out: dict[str, list[dict]] = {}
    for mechanism in data["rows"]:
        seen: dict[tuple, dict] = {}
        for finder in data["finders"]:
            answer = load_answer(run_root, os_id, finder, mechanism)
            assert answer is not None
            for item in answer["parts"]:
                for control, cites in ((False, item["lines"]), (True, item["control"])):
                    for cite in cites:
                        if cite["path"] in outside:
                            continue
                        key = (cite["path"], cite["line"], item["part"])
                        entry = seen.setdefault(key, {**cite, "part": item["part"]})
                        if control:
                            entry["control"] = True
        if seen:
            out[mechanism] = list(seen.values())
    return out


def overlay(
    base: dict[str, list[dict]], new: dict[str, list[dict]], tree: Path
) -> tuple[dict[str, list[dict]], int]:
    """Lay a second look's lines over the first round's.

    A packet shows a limited number of found files. The arbiters have already
    judged the earlier ones, so where there is no room for a new file an
    earlier one gives way, the last a packet would take first.
    """
    out = {mechanism: list(cites) for mechanism, cites in base.items()}
    dropped = 0
    for mechanism, cites in new.items():
        fresh = {cite["path"] for cite in cites}
        earlier = list(out.get(mechanism, []))
        while earlier:
            order = packet.found_order(tree, [*cites, *earlier])
            if all(path in order[: packet.FOUND_FILES] for path in fresh):
                break
            last = next((path for path in reversed(order) if path not in fresh), None)
            if last is None:
                break
            earlier = [cite for cite in earlier if cite["path"] != last]
            dropped += 1
        out[mechanism] = [*cites, *earlier]
    return out, dropped


def write_found(run_root: Path, os_id: str) -> tuple[Path, str]:
    """Write the found file of the rounds answered so far; say what is in it."""
    first = require_round(run_root, os_id, FIRST)
    second = load_round(run_root, os_id, SECOND)
    todo = pending(run_root, os_id)
    if todo:
        raise SystemExit(f"{len(todo)} finder batches are still pending; see `evalos find status`")

    def dump(path: Path, mechanisms: dict[str, list[dict]]) -> int:
        data = {"schema": FOUND_SCHEMA, "os": os_id, "mechanisms": mechanisms}
        path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return sum(len(cites) for cites in mechanisms.values())

    one = found_path(run_root, os_id, FIRST)
    if second is None:
        cites = _cites(run_root, os_id, first)
        total = dump(one, cites)
        return one, (
            f"{one.name}: lines for {len(cites)} of {len(first['rows'])} mechanisms, {total} lines"
        )
    if _sha256(one.read_bytes()) != second["second_look_of"]["found_sha256"]:
        raise SystemExit(f"{one} is not the file the second look was started from")
    base = json.loads(one.read_text(encoding="utf-8"))["mechanisms"]
    new = _cites(run_root, os_id, second)
    merged, dropped = overlay(base, new, Path(second["tree"]))
    two = found_path(run_root, os_id, SECOND)
    total = dump(two, merged)
    return two, (
        f"{two.name}: the second look added lines to {len(new)} of {len(second['rows'])} "
        f"mechanisms ({dropped} earlier files gave way); {total} lines in all"
    )
