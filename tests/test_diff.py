import unittest

from evalos import baseline, diff

from . import fixtures


class KappaTests(unittest.TestCase):
    def test_perfect_and_chance_agreement(self) -> None:
        self.assertEqual(diff.cohen_kappa([(1, 1), (2, 2), (3, 3)], ordinal=True), 1.0)
        pairs = [("a", "a"), ("a", "b"), ("b", "a"), ("b", "b")]
        self.assertAlmostEqual(diff.cohen_kappa(pairs) or 0.0, 0.0)

    def test_textbook_unweighted_value(self) -> None:
        # 2x2 table [[20, 5], [10, 15]]: p_o = 0.7, p_e = 0.5, kappa = 0.4
        pairs = [("y", "y")] * 20 + [("y", "n")] * 5 + [("n", "y")] * 10 + [("n", "n")] * 15
        kappa = diff.cohen_kappa(pairs)
        assert kappa is not None
        self.assertAlmostEqual(kappa, 0.4)

    def test_linear_weights_penalise_distance(self) -> None:
        near = [(1, 2), (2, 3), (3, 3), (1, 1), (2, 2), (3, 2)]
        far = [(1, 3), (2, 3), (3, 3), (1, 1), (2, 2), (3, 1)]
        near_kappa = diff.cohen_kappa(near, ordinal=True)
        far_kappa = diff.cohen_kappa(far, ordinal=True)
        assert near_kappa is not None and far_kappa is not None
        self.assertGreater(near_kappa, far_kappa)

    def test_undefined_when_only_one_category_is_used(self) -> None:
        self.assertIsNone(diff.cohen_kappa([(2, 2), (2, 2)], ordinal=True))
        self.assertIsNone(diff.cohen_kappa([]))


class CompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self.taxonomy = fixtures.taxonomy()
        self.reference = fixtures.evaluation()

    def test_identical_evaluations_agree_completely(self) -> None:
        result = diff.compare(self.taxonomy, self.reference, fixtures.evaluation(), "toy")
        self.assertEqual(result.presence.exact_pct, 100.0)
        self.assertEqual(result.disagreements, [])
        self.assertEqual(result.htotal["delta"], 0.0)
        self.assertEqual(result.evidence["rows_citing_a_reference_file_pct"], 100.0)
        for agreement in result.dimensions.values():
            self.assertEqual(agreement.exact, agreement.compared)

    def test_presence_disagreement_is_not_counted_as_a_dimension_one(self) -> None:
        candidate = fixtures.evaluation()
        candidate["mechanisms"]["C1a.1"] = fixtures.absent_row()
        result = diff.compare(self.taxonomy, self.reference, candidate, "toy")
        self.assertEqual(result.presence.exact, 3)
        self.assertEqual(result.confusion, {"present->absent": 1})
        self.assertEqual(result.dimensions["D"].compared, 1)
        self.assertEqual(
            result.disagreements, [{"mechanism": "C1a.1", "presence": ["present", "absent"]}]
        )
        self.assertLess(result.htotal["delta"], 0)

    def test_dimension_disagreement_lists_both_values(self) -> None:
        candidate = fixtures.evaluation()
        candidate["mechanisms"]["C1a.1"] = fixtures.present_row(d=3, t_maintained=1)
        result = diff.compare(self.taxonomy, self.reference, candidate, "toy")
        self.assertEqual(
            result.disagreements,
            [{"mechanism": "C1a.1", "D": [2, 3], "T_maintained": [2, 1], "T": [2, 1]}],
        )
        self.assertEqual(result.dimensions["D"].within_one, 2)

    def test_evidence_overlap_counts_directory_citations(self) -> None:
        self.reference["mechanisms"]["C1a.1"]["implementation"]["source_files"] = ["kernel/"]
        result = diff.compare(self.taxonomy, self.reference, fixtures.evaluation(), "toy")
        self.assertEqual(result.evidence["rows_citing_a_reference_file"], 2)


class PeerBaselineTests(unittest.TestCase):
    def test_prediction_is_the_modal_cell(self) -> None:
        taxonomy = fixtures.taxonomy()
        peers = {name: fixtures.evaluation() for name in ("a", "b", "c")}
        peers["c"]["mechanisms"]["C1a.1"] = fixtures.present_row(d=3)
        peers["c"]["mechanisms"]["C1a.2"] = fixtures.present_row()
        prediction = baseline.predict_from_peers(taxonomy, peers)["mechanisms"]
        self.assertEqual(prediction["C1a.1"]["D"], 2)
        self.assertEqual(prediction["C1a.2"], {"status": "scored", "P": 0})
        self.assertEqual(prediction["C2b.1"]["status"], "xref")

    def test_ties_resolve_the_same_way_every_time(self) -> None:
        taxonomy = fixtures.taxonomy()
        peers = {"a": fixtures.evaluation(), "b": fixtures.evaluation()}
        peers["b"]["mechanisms"]["C1a.1"] = fixtures.absent_row()
        peers["a"]["mechanisms"]["C2a.1"] = fixtures.present_row(d=1)
        prediction = baseline.predict_from_peers(taxonomy, peers)["mechanisms"]
        self.assertEqual(prediction["C1a.1"]["P"], 1)  # present wins a presence tie
        self.assertEqual(prediction["C2a.1"]["D"], 1)  # lower value wins a dimension tie


if __name__ == "__main__":
    unittest.main()
