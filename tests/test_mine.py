import re
import unittest

from evalos import baseline, mine
from evalos.goldset import GoldFile, GoldRow

from . import fixtures


def row(
    mechanism: str, options: tuple[str, ...], paths: tuple[str, ...], presence="present"
) -> GoldRow:
    files = tuple(GoldFile("toy", path, None, None, False) for path in paths)
    return GoldRow(mechanism, presence, {}, files, (), options, ())


class MiningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = {
            "a": {
                "C1a.1": row("C1a.1", ("CONFIG_STACKPROTECTOR=y",), ("kernel/stackprotector.c",)),
                "C1a.2": row("C1a.2", ("VMAP_STACK",), ("kernel/main.c",)),
            },
            "b": {
                "C1a.1": row("C1a.1", ("__stack_chk_guard in kern_ssp",), ("sys/kern/kern_ssp.c",)),
                "C1a.2": row("C1a.2", ("ignored",), ("x/y.c",), presence="absent"),
            },
        }

    def test_terms_come_from_present_rows_and_look_like_symbols(self) -> None:
        found = mine.mine(self.rows)
        terms = next(p for p in found["C1a.1"] if p.id == "terms")
        self.assertTrue(re.search(terms.pattern, "CONFIG_STACKPROTECTOR"))
        self.assertTrue(re.search(terms.pattern, "__stack_chk_guard"))
        self.assertFalse(re.search(terms.pattern, "ignored"))
        files = next(p for p in found["C1a.1"] if p.id == "files")
        self.assertTrue(re.search(files.pattern, "arch/x/stackprotector.h"))
        self.assertNotIn("main", next(p for p in found["C1a.2"] if p.id == "terms").pattern)

    def test_mining_is_deterministic_and_never_sees_the_held_out_system(self) -> None:
        self.assertEqual(mine.mine(self.rows), mine.mine(dict(reversed(self.rows.items()))))
        without_b = mine.mine({"a": self.rows["a"]})
        self.assertNotIn("kern_ssp", str(without_b))

    def test_own_probes_include_the_cited_paths(self) -> None:
        own = mine.own_probes("toy", self.rows["a"])
        cited = next(p for p in own["C1a.1"] if p.id == "cited")
        self.assertTrue(re.search(cited.pattern, "kernel/stackprotector.c"))
        self.assertFalse(re.search(cited.pattern, "kernel/stackprotector.c.orig/x"))
        self.assertIn("probes", mine.to_yaml_data(own)["C1a.1"])


class BaselinePoolTests(unittest.TestCase):
    def test_a_single_system_is_predicted_from_the_whole_pool(self) -> None:
        import tempfile
        from pathlib import Path

        import yaml

        taxonomy = fixtures.taxonomy()
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("toy", "peer"):
                data = fixtures.evaluation()
                data["os"] = name
                Path(tmp, f"evaluation-{name}.yaml").write_text(yaml.safe_dump(data))
            result = baseline.leave_one_out(taxonomy, Path(tmp), ["toy"], pool=["toy", "peer"])
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0].presence.exact_pct, 100.0)
            with self.assertRaises(SystemExit):
                baseline.leave_one_out(taxonomy, Path(tmp), ["toy"])


if __name__ == "__main__":
    unittest.main()
