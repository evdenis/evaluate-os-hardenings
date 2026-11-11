"""Small synthetic catalogue and evaluations shared by the tests."""

from __future__ import annotations

import copy
import os
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
REVIEW_DATE = "2026-01-01"


def golden_dir() -> Path | None:
    """Reference evaluations to test against, when a research checkout is around."""
    candidates = []
    if os.environ.get("EVALOS_GOLDEN"):
        candidates.append(Path(os.environ["EVALOS_GOLDEN"]))
    candidates.append(SKILL_ROOT.parent / "os-hardening-evaluation-research" / "evaluation")
    # Mounted as a submodule at <research>/.claude/skills/evaluate-os
    candidates.append(SKILL_ROOT.parent.parent.parent / "evaluation")
    for path in candidates:
        if any(path.glob("evaluation-*.yaml")):
            return path
    return None


def taxonomy() -> dict:
    return {
        "schema_version": 1,
        "evaluation_review_date": REVIEW_DATE,
        "dimension_weights": {"balanced": {"w_d": 0.25, "w_s": 0.35, "w_a": 0.25, "w_t": 0.15}},
        "category_weights": {"general_purpose_server": {"C1": 0.6, "C2": 0.4}},
        "operating_systems": {
            "toy": {
                "name": "Toy",
                "repo_url": "https://example.org/toy.git",
                "evaluated_ref": "a" * 40,
                "web": {"kind": "github", "base_url": "https://example.org/toy"},
            }
        },
        "mechanisms": {
            "C1a.1": {"category": "C1", "name": "one", "os_hints": {}},
            "C1a.2": {"category": "C1", "name": "two", "os_hints": {}},
            "C2a.1": {
                "category": "C2",
                "name": "three",
                "dependencies": ["C1a.1"],
                "os_hints": {},
            },
            "C2b.1": {"category": "C2", "name": "four", "xref_target": "C1a.2", "os_hints": {}},
        },
    }


def present_row(d=2, s=2, a=2, t_age=3, t_maintained=2, rationale=None) -> dict:
    return {
        "status": "scored",
        "P": 1,
        "D": d,
        "S": s,
        "A": a,
        "T": min(t_age, t_maintained),
        "T_age": t_age,
        "T_maintained": t_maintained,
        "implementation": {"source_files": ["kernel/main.c:1-3 (entry)"], "config_options": []},
        "commits": [],
        "rationale": rationale or f"P=1. D={d}. S={s}; decisive property: test. A={a}.",
        "last_updated": REVIEW_DATE,
    }


def absent_row() -> dict:
    return {
        "status": "scored",
        "P": 0,
        "D": 0,
        "S": 0,
        "A": 0,
        "T": 0,
        "T_age": 0,
        "T_maintained": 0,
        "implementation": {"source_files": ["kernel/main.c (no guard)"]},
        "rationale": "P=0: the surface exists and nothing guards it.",
        "last_updated": REVIEW_DATE,
    }


def evaluation() -> dict:
    return copy.deepcopy(
        {
            "os": "toy",
            "schema_version": 1,
            "baseline_class": "shipped-default",
            "default_config": "toy defconfig",
            "mechanisms": {
                "C1a.1": present_row(),
                "C1a.2": absent_row(),
                "C2a.1": present_row(s=2),
                "C2b.1": {
                    "status": "xref",
                    "P": 0,
                    "D": 0,
                    "S": 0,
                    "A": 0,
                    "T": 0,
                    "T_age": 0,
                    "T_maintained": 0,
                    "rationale": "xref to C1a.2.",
                    "last_updated": REVIEW_DATE,
                },
            },
        }
    )
