import unittest

import yaml
from evalos import scaffold, yaml_io

from . import fixtures

HAND_WRITTEN = """\
# header comment
os: toy
schema_version: 1

mechanisms:

  # --- section banner ---
  C1a.1:
    status: scored
    P: 1
    rationale: >-
      folded text
      continues here

    last_updated: "2026-01-01"

  # --- another banner ---
  C1a.2:
      status: scored   # odd indent, kept as is
      P: 0
  C2a.1:
    status: not_started
# trailing comment
"""


class RowSpliceTests(unittest.TestCase):
    def test_spans_cover_rows_and_nothing_between_them(self) -> None:
        spans = yaml_io.row_spans(HAND_WRITTEN)
        self.assertEqual(list(spans), ["C1a.1", "C1a.2", "C2a.1"])
        self.assertTrue(yaml_io.row_text(HAND_WRITTEN, "C1a.1").endswith('"2026-01-01"\n'))
        self.assertNotIn("banner", yaml_io.row_text(HAND_WRITTEN, "C1a.1"))
        self.assertEqual(
            yaml_io.row_text(HAND_WRITTEN, "C2a.1"), "  C2a.1:\n    status: not_started\n"
        )

    def test_splicing_a_row_back_is_the_identity(self) -> None:
        for mechanism_id in yaml_io.row_spans(HAND_WRITTEN):
            block = yaml_io.row_text(HAND_WRITTEN, mechanism_id)
            self.assertEqual(yaml_io.replace_row(HAND_WRITTEN, mechanism_id, block), HAND_WRITTEN)

    def test_replacing_a_row_touches_only_its_lines(self) -> None:
        block = yaml_io.render_row("C1a.2", fixtures.absent_row())
        result = yaml_io.replace_row(HAND_WRITTEN, "C1a.2", block)
        before, after = HAND_WRITTEN.splitlines(), result.splitlines()
        span = yaml_io.row_spans(HAND_WRITTEN)["C1a.2"]
        self.assertEqual(before[: span.start], after[: span.start])
        tail = len(before) - span.end
        self.assertEqual(before[-tail:], after[-tail:])
        self.assertEqual(yaml.safe_load(result)["mechanisms"]["C1a.2"]["P"], 0)

    def test_wrong_block_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            yaml_io.replace_row(HAND_WRITTEN, "C1a.2", "  C1a.1:\n    status: scored\n")
        with self.assertRaises(KeyError):
            yaml_io.replace_row(HAND_WRITTEN, "C9.9", "  C9.9:\n    status: scored\n")


class CanonicalRenderingTests(unittest.TestCase):
    def test_rendering_round_trips_and_is_idempotent(self) -> None:
        row = fixtures.present_row(rationale="P=1. " + "long prose " * 30 + "S=2.")
        row["fork_notes"] = None
        row["commits"] = [{"description": "x", "date": "2020-01-02", "hash": "a" * 40}]
        text = yaml_io.render_row("C1a.1", row)
        parsed = yaml.safe_load("mechanisms:\n" + text)["mechanisms"]["C1a.1"]
        self.assertEqual(parsed["fork_notes"], None)
        self.assertIn("fork_notes: null", text)
        self.assertEqual(parsed["commits"][0]["date"], "2020-01-02")
        self.assertEqual(" ".join(parsed["rationale"].split()), " ".join(row["rationale"].split()))
        self.assertEqual(yaml_io.render_row("C1a.1", parsed), text)
        self.assertLess(max(len(line) for line in text.splitlines()), 100)

    def test_key_order_is_canonical(self) -> None:
        text = yaml_io.render_row("C1a.1", {"rationale": "r", "P": 1, "status": "scored", "zz": 1})
        keys = [line.split(":")[0].strip() for line in text.splitlines()[1:]]
        self.assertEqual(keys, ["status", "P", "rationale", "zz"])

    def test_scaffold_has_one_unstarted_row_per_mechanism(self) -> None:
        taxonomy = fixtures.taxonomy()
        text = scaffold.render(taxonomy, "toy", {"default_config": "toy defconfig"})
        data = yaml.safe_load(text)
        self.assertEqual(list(data["mechanisms"]), list(taxonomy["mechanisms"]))
        self.assertEqual({r["status"] for r in data["mechanisms"].values()}, {"not_started"})
        self.assertEqual(data["default_config"], "toy defconfig")
        self.assertEqual(list(yaml_io.row_spans(text)), list(taxonomy["mechanisms"]))
        self.assertEqual(scaffold.missing_and_extra(taxonomy, data), ([], []))


if __name__ == "__main__":
    unittest.main()
