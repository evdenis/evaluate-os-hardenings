import unittest

from evalos import scoring_core as core

from . import fixtures


class ScoringCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.taxonomy = fixtures.taxonomy()
        self.evaluation = fixtures.evaluation()
        self.mechs = core.build_mechanisms(self.taxonomy, self.evaluation)

    def test_categories_follow_numeric_order(self) -> None:
        taxonomy = {"mechanisms": {f"C{n}.1": {"category": f"C{n}"} for n in (10, 2, 1)}}
        self.assertEqual(core.categories_of(taxonomy), ["C1", "C2", "C10"])

    def test_hm_is_the_weighted_sum_times_presence(self) -> None:
        present, absent = self.mechs[0], self.mechs[1]
        weights = core.get_weights(self.taxonomy)
        self.assertAlmostEqual(core.compute_hm(present, *weights), 0.5 + 0.7 + 0.5 + 0.3)
        self.assertEqual(core.compute_hm(absent, *weights), 0)

    def test_dependency_caps_strength_one_above_prerequisite(self) -> None:
        self.evaluation["mechanisms"]["C1a.1"] = fixtures.present_row(s=1)
        self.evaluation["mechanisms"]["C2a.1"] = fixtures.present_row(s=3)
        mechs = core.build_mechanisms(self.taxonomy, self.evaluation)
        mech_map = {m.id: m for m in mechs}
        self.assertEqual(core.compute_effective_s(mech_map["C2a.1"], mech_map), 2)
        self.assertEqual(core.capping_dependencies(mech_map["C2a.1"], mech_map), ["C1a.1"])

    def test_absent_prerequisite_caps_strength_at_one(self) -> None:
        self.evaluation["mechanisms"]["C1a.1"] = fixtures.absent_row()
        self.evaluation["mechanisms"]["C2a.1"] = fixtures.present_row(s=3)
        mechs = core.build_mechanisms(self.taxonomy, self.evaluation)
        mech_map = {m.id: m for m in mechs}
        self.assertEqual(core.compute_effective_s(mech_map["C2a.1"], mech_map), 1)

    def test_htotal_renormalises_over_applicable_categories(self) -> None:
        full = core.compute_htotal(self.taxonomy, self.mechs)
        self.assertEqual(full, core.round2(core.round3(0.6 * 1.0) + core.round3(0.4 * 2.0)))
        for mid in ("C2a.1",):
            self.evaluation["mechanisms"][mid] = {
                "status": "na",
                "P": None,
                "rationale": "N/A",
                "last_updated": fixtures.REVIEW_DATE,
            }
        mechs = core.build_mechanisms(self.taxonomy, self.evaluation)
        weights = core.get_effective_category_weights(self.taxonomy, mechs)
        self.assertEqual(weights, {"C1": 1.0, "C2": 0.0})

    def test_reference_evaluation_passes_the_contract(self) -> None:
        self.assertEqual(core.validate_taxonomy(self.taxonomy), [])
        errors = core.validate_evaluation(self.taxonomy, self.evaluation, self.mechs, "toy")
        self.assertEqual(errors, [])

    def test_expected_counts_are_an_optional_redundancy_check(self) -> None:
        self.assertEqual(core.validate_taxonomy(self.taxonomy, {"C1": 2, "C2": 2}), [])
        errors = core.validate_taxonomy(self.taxonomy, {"C1": 3, "C2": 2})
        self.assertTrue(any("expected 5" in e for e in errors))
        self.assertTrue(any("C1: 2 mechanisms, expected 3" in e for e in errors))

    def test_contract_violations_are_reported(self) -> None:
        cases = {
            "unfinished status": lambda row: row.update(status="needs_evidence"),
            "last_updated": lambda row: row.update(last_updated="2020-01-01"),
            "rationale must state the recorded strength": lambda row: row.update(S=3),
            "T=2 but min": lambda row: row.update(T_maintained=1),
            "requires source_files or config_options": lambda row: row.update(implementation={}),
        }
        for expected, mutate in cases.items():
            with self.subTest(expected):
                evaluation = fixtures.evaluation()
                mutate(evaluation["mechanisms"]["C1a.1"])
                mechs = core.build_mechanisms(self.taxonomy, evaluation)
                errors = core.validate_evaluation(self.taxonomy, evaluation, mechs, "toy")
                self.assertTrue(any(expected in e for e in errors), errors)

    def test_capped_strength_must_be_explained(self) -> None:
        evaluation = fixtures.evaluation()
        evaluation["mechanisms"]["C1a.1"] = fixtures.present_row(s=1)
        evaluation["mechanisms"]["C2a.1"] = fixtures.present_row(s=3)
        mechs = core.build_mechanisms(self.taxonomy, evaluation)
        errors = core.validate_evaluation(self.taxonomy, evaluation, mechs, "toy")
        self.assertTrue(any("capping prerequisite (C1a.1)" in e for e in errors), errors)
        evaluation["mechanisms"]["C2a.1"]["rationale"] += " Capped by C1a.1."
        mechs = core.build_mechanisms(self.taxonomy, evaluation)
        self.assertEqual(core.validate_evaluation(self.taxonomy, evaluation, mechs, "toy"), [])

    def test_arm64_overlay_replaces_base_fields(self) -> None:
        evaluation = fixtures.evaluation()
        evaluation["arm64_default_config"] = "toy arm64"
        evaluation["mechanisms"]["C1a.1"]["arm64"] = {"D": 3}
        derived = core.apply_arm64_overlay(evaluation, "toy-arm64")
        self.assertEqual(derived["os"], "toy-arm64")
        self.assertEqual(derived["default_config"], "toy arm64")
        self.assertEqual(derived["mechanisms"]["C1a.1"]["D"], 3)
        self.assertNotIn("arm64", derived["mechanisms"]["C1a.1"])
        self.assertEqual(core.derived_base("toy-arm64"), "toy")
        self.assertIsNone(core.derived_base("toy"))


if __name__ == "__main__":
    unittest.main()
