"""Every gate a finished evaluation has to pass, in one call.

Schema, the scoring contract (``validate_evaluation``), commit evidence and
source evidence. A candidate produced by the pipeline and a reference file kept
in a research repository go through exactly the same checks.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import jsonschema
import yaml

from . import commits, evidence, scoring_core


def schema_errors(catalog_dir: Path, evaluation: dict, os_id: str) -> list[str]:
    schema = json.loads(
        (catalog_dir / "schema" / "evaluation.schema.json").read_text(encoding="utf-8")
    )
    validator = jsonschema.Draft202012Validator(schema)
    errors = []
    for error in sorted(validator.iter_errors(evaluation), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(part) for part in error.absolute_path) or "<root>"
        errors.append(f"[{os_id}] schema: {where}: {error.message}")
    return errors


def check_evaluation(
    taxonomy: dict,
    catalog_dir: Path,
    eval_dir: Path,
    os_id: str,
    source_root: Path,
    *,
    strict: bool = False,
    allow_unfinished: bool = False,
) -> list[str]:
    """Return every violation found in ``eval_dir/evaluation-{os_id}.yaml``.

    ``strict`` requires the clones at their exact evaluated refs and verifies
    every cited path, line range and commit against them. Those source gates
    apply to systems in the catalogue's registry; an evaluation of any other
    tree is checked against the schema and the scoring contract. ``allow_unfinished``
    tolerates ``not_started``/``needs_evidence`` rows, for checking a run that
    is still in progress.
    """
    path = eval_dir / f"evaluation-{os_id}.yaml"
    if not path.is_file():
        return [f"[{os_id}] {path} does not exist"]
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    errors = schema_errors(catalog_dir, raw, os_id)

    columns = [os_id]
    if any(isinstance(row, dict) and "arm64" in row for row in raw.get("mechanisms", {}).values()):
        columns.append(os_id + scoring_core.ARM64_SUFFIX)
    for column in columns:
        evaluation = scoring_core.load_evaluation(eval_dir, column)
        mechanisms = scoring_core.build_mechanisms(taxonomy, evaluation)
        found = scoring_core.validate_evaluation(taxonomy, evaluation, mechanisms, column)
        if allow_unfinished:
            found = [error for error in found if "unfinished status" not in error]
        errors += found

    if os_id not in taxonomy.get("operating_systems", {}):
        # A tree outside the catalogue's registry has no repository record to
        # resolve citations and commits against. A candidate's citations come
        # from the run's own packets, so there is nothing more to verify here.
        return errors

    with contextlib.redirect_stdout(io.StringIO()):
        commit_errors, _ = commits.check_os(os_id, taxonomy, source_root, strict, eval_dir=eval_dir)
    errors += [f"[{os_id}] commit: {error}" for error in commit_errors]
    link_errors, _, _ = evidence.check_evaluations(
        [os_id], taxonomy, source_root, strict, eval_dir=eval_dir
    )
    errors += [f"[{os_id}] evidence: {error}" for error in link_errors]
    return errors
