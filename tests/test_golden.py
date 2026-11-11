"""Checks against real reference evaluations; skipped when none are available."""

import unittest
from pathlib import Path

import yaml
from evalos import check, diff, scoring_core, workspace, yaml_io
from evalos.goldset import golden_os_ids

from . import fixtures

FOUND = fixtures.golden_dir()
GOLDEN = FOUND or Path()


@unittest.skipIf(FOUND is None, "no reference evaluations found (set EVALOS_GOLDEN)")
class GoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = workspace.DEFAULT_CATALOG
        cls.taxonomy = scoring_core.load_taxonomy(cls.catalog / "taxonomy.yaml")
        cls.os_ids = golden_os_ids(GOLDEN, cls.taxonomy)

    def test_every_reference_passes_every_gate(self) -> None:
        for os_id in self.os_ids:
            with self.subTest(os_id):
                # A source root that does not exist keeps this to the offline
                # gates: the result must not depend on which clones are around.
                errors = check.check_evaluation(
                    self.taxonomy, self.catalog, GOLDEN, os_id, GOLDEN / "no-such-sources"
                )
                self.assertEqual(errors, [])

    def test_row_spans_match_the_parsed_rows_and_splice_back_exactly(self) -> None:
        for os_id in self.os_ids:
            with self.subTest(os_id):
                text = (GOLDEN / f"evaluation-{os_id}.yaml").read_text(encoding="utf-8")
                rows = yaml.safe_load(text)["mechanisms"]
                spans = yaml_io.row_spans(text)
                self.assertEqual(list(spans), list(rows))
                lines = text.splitlines(keepends=True)
                for mechanism_id, span in spans.items():
                    block = "".join(lines[span.start : span.end])
                    parsed = yaml.safe_load("mechanisms:\n" + block)["mechanisms"][mechanism_id]
                    self.assertEqual(parsed, rows[mechanism_id], mechanism_id)
                ids = list(spans)
                for mechanism_id in (ids[0], ids[len(ids) // 2], ids[-1]):
                    block = yaml_io.row_text(text, mechanism_id)
                    self.assertEqual(yaml_io.replace_row(text, mechanism_id, block), text)

    def test_canonical_rendering_preserves_every_reference_row(self) -> None:
        def squash(value):
            if isinstance(value, str):
                return " ".join(value.split())
            if isinstance(value, dict):
                return {key: squash(item) for key, item in value.items()}
            if isinstance(value, list):
                return [squash(item) for item in value]
            return value

        for os_id in self.os_ids:
            rows = scoring_core.load_yaml(GOLDEN / f"evaluation-{os_id}.yaml")["mechanisms"]
            for mechanism_id, row in rows.items():
                text = yaml_io.render_row(mechanism_id, row)
                parsed = yaml.safe_load("mechanisms:\n" + text)["mechanisms"][mechanism_id]
                self.assertEqual(squash(parsed), squash(row), f"{os_id} {mechanism_id}")

    def test_a_reference_compared_with_itself_agrees_completely(self) -> None:
        for os_id in self.os_ids:
            with self.subTest(os_id):
                result = diff.compare_dirs(self.taxonomy, GOLDEN, GOLDEN, os_id)
                self.assertEqual(result.disagreements, [])
                self.assertEqual(result.htotal["delta"], 0.0)
                self.assertEqual(result.htotal_max_abs_delta, 0.0)


if __name__ == "__main__":
    unittest.main()
