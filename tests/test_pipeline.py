"""End-to-end checks of the deterministic stages on a tiny synthetic kernel."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml
from evalos import check, decide, fill, history, packet, pipeline, probes, rules, yaml_io
from evalos import scoring_core as core
from evalos import workspace as ws

from . import fixtures

FILES = {
    "kernel/guard.c": "void __stack_chk_fail(void) { panic(); }\nint stack_canary;\n",
    "kernel/main.c": "int main(void) { return 0; }\n",
    "Makefile": "CFLAGS += -fstack-protector-strong\n",
    "arch/other/guard.c": "void __stack_chk_fail(void);\n",
    "tests/guard_test.c": "void __stack_chk_fail(void);\n",
}


def git(repo: Path, *args: str, date: str = "2020-01-01T12:00:00") -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": date,
        "GIT_COMMITTER_DATE": date,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.org",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.org",
    }
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env
    )
    return result.stdout.strip()


def make_repo(root: Path) -> tuple[Path, str]:
    repo = root / "sources" / "toy"
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    for name, text in FILES.items():
        if name == "kernel/guard.c":
            continue
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "import", date="2015-03-01T12:00:00")
    (repo / "kernel/canary.c").write_text(FILES["kernel/guard.c"])
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "kernel: add stack canary", date="2018-06-01T12:00:00")
    git(repo, "mv", "kernel/canary.c", "kernel/guard.c")
    git(repo, "commit", "-q", "-m", "kernel: rename canary.c", date="2019-01-01T12:00:00")
    for index, (subject, date) in enumerate(
        [
            ("guard: handle nested faults", "2025-03-01T12:00:00"),
            ("treewide: fix typos", "2025-04-01T12:00:00"),
            ("guard: harden check", "2025-09-01T12:00:00"),
        ]
    ):
        with (repo / "kernel/guard.c").open("a") as handle:
            handle.write(f"/* change {index} */\n")
        git(repo, "commit", "-q", "-am", subject, date=date)
    return repo, git(repo, "rev-parse", "HEAD")


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="evalos-test-"))
        cls.repo, cls.ref = make_repo(cls.tmp)
        cls.taxonomy = fixtures.taxonomy()
        cls.taxonomy["operating_systems"]["toy"]["evaluated_ref"] = cls.ref
        catalog_dir = cls.tmp / "catalog"
        (catalog_dir / "schema").mkdir(parents=True)
        (catalog_dir / "taxonomy.yaml").write_text(yaml.safe_dump(cls.taxonomy, sort_keys=False))
        shutil.copy(
            ws.DEFAULT_CATALOG / "schema" / "evaluation.schema.json", catalog_dir / "schema"
        )
        cls.space = ws.Workspace(catalog_dir, None, cls.tmp / "sources", cls.tmp / "runs")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp)

    # -- history ------------------------------------------------------------

    def test_buckets(self) -> None:
        review = history.parse_date("2026-01-01")
        self.assertEqual(history.bucket_age(history.parse_date("2025-06-01"), review), 1)
        self.assertEqual(history.bucket_age(history.parse_date("2022-06-01"), review), 2)
        self.assertEqual(history.bucket_age(history.parse_date("2019"), review), 3)
        self.assertEqual([history.bucket_maintained(n) for n in (0, 1, 10, 11)], [1, 2, 2, 3])
        self.assertEqual(
            str(history.months_before(history.parse_date("2026-03-31"), 1)), "2026-02-28"
        )
        self.assertEqual(str(history.months_before(review, 18)), "2024-07-01")

    def test_introduction_follows_a_rename(self) -> None:
        intro = history.introduction(self.repo, self.ref, "kernel/guard.c")
        self.assertEqual(str(intro.author_date), "2018-06-01")
        self.assertEqual(intro.subject, "kernel: add stack canary")
        self.assertFalse(intro.left_censored)
        root = history.introduction(self.repo, self.ref, "kernel/main.c")
        self.assertTrue(root.left_censored)
        missing = history.introduction(self.repo, self.ref, "kernel/nope.c")
        self.assertIsNone(missing.commit)

    def test_maintenance_skips_janitorial_commits(self) -> None:
        review = history.parse_date(fixtures.REVIEW_DATE)
        span = history.window(self.repo, self.ref, review, "ref-until-review")
        assert span is not None
        found = history.maintenance(self.repo, span, ["kernel/guard.c"])
        self.assertEqual(found["commits"], 2)
        self.assertEqual(found["excluded"], {"janitorial": 1})
        self.assertEqual(history.maintenance(self.repo, span, ["kernel/main.c"])["commits"], 0)

    # -- probes and rules ----------------------------------------------------

    def test_catalogue_covers_every_mechanism_and_compiles(self) -> None:
        catalogue = probes.load_probes(ws.PROBES_DIR)
        shipped = core.load_taxonomy(ws.DEFAULT_CATALOG / "taxonomy.yaml")
        self.assertEqual(sorted(catalogue), sorted(shipped["mechanisms"]))
        self.assertTrue(all(entry["probes"] for entry in catalogue.values()))
        self.assertEqual(probes.lint(ws.PROBES_DIR), [])

    def test_probe_hits_are_flagged_and_ranked_stably(self) -> None:
        profile = probes.load_profile(ws.PROBES_DIR, "toy")
        profile.out_of_target = (__import__("re").compile(r"^arch/other/"),)
        files = probes.tracked_files(self.repo)
        entry = probes.load_probes(ws.PROBES_DIR)["C1a.1"]
        results = probes.run_mechanism(self.repo, files, profile, entry["probes"])
        ranked = probes.rank_files(results)
        self.assertEqual(ranked[0].path, "kernel/guard.c")
        self.assertNotIn("tests/guard_test.c", [item.path for item in ranked])
        self.assertFalse(next(i for i in ranked if i.path == "arch/other/guard.c").in_target)
        again = probes.rank_files(probes.run_mechanism(self.repo, files, profile, entry["probes"]))
        self.assertEqual(ranked, again)
        proposal = rules.propose_presence(
            self.taxonomy["mechanisms"]["C1a.1"], entry, profile, results
        )
        self.assertEqual((proposal["value"], proposal["rule"]), ("present", "R-P1-HIGH"))

    def test_presence_rules(self) -> None:
        profile = probes.load_profile(ws.PROBES_DIR, "toy")
        tax = {"name": "x"}
        self.assertEqual(
            rules.propose_presence({"xref_target": "C1a.1"}, {}, profile, [])["value"], "xref"
        )
        missing = rules.propose_presence(tax, {"requires_hw": ["mte"]}, profile, [])
        self.assertEqual((missing["value"], missing["missing_hw"]), ("na", ["mte"]))
        nothing = rules.propose_presence(tax, {"equivalents": ["a"]}, profile, [])
        self.assertEqual((nothing["rule"], nothing["confidence"]), ("R-P0-NONE", "low"))
        self.assertTrue(rules.needs_adjudication(nothing))

    # -- collect → decide → fill → check -------------------------------------

    def _collect(self, run: str) -> dict:
        return pipeline.collect(self.space, self.taxonomy, "toy", run, blind=True)

    def test_collect_is_byte_reproducible(self) -> None:
        first, second = self._collect("r1"), self._collect("r2")
        self.assertEqual(first["packets_sha256"], second["packets_sha256"])
        for mechanism in self.taxonomy["mechanisms"]:
            one = pipeline.packet_path(self.tmp / "runs" / "r1", "toy", mechanism).read_bytes()
            two = pipeline.packet_path(self.tmp / "runs" / "r2", "toy", mechanism).read_bytes()
            self.assertEqual(one, two)
        pkt = pipeline.load_packet(self.space, "r1", "toy", "C1a.1")
        self.assertTrue(packet.verify(pkt))
        self.assertNotIn(str(self.tmp), json.dumps(pkt))
        self.assertEqual(pkt["proposals"]["T_age"]["value"], 3)
        self.assertEqual(pkt["history"]["maintenance"]["commits"], 2)

    def test_collect_refuses_a_tree_that_is_not_the_pinned_one(self) -> None:
        taxonomy = json.loads(json.dumps(self.taxonomy))
        taxonomy["operating_systems"]["toy"]["evaluated_ref"] = "b" * 40
        with self.assertRaises(SystemExit):
            pipeline.collect(self.space, taxonomy, "toy", "bad", blind=True)

    def _decision(self, pkt: dict, arbiter: str, **changes) -> dict:
        data = decide.template(pkt, arbiter)
        if pkt["proposals"]["presence"]["value"] == "present":
            data.update(
                D=2,
                S=2,
                A=2,
                evidence=pkt["hits_by_role"]["presence"][:1],
                decisive_property="canary checked on every return",
                reasons={
                    "presence": "compiler stack protector with a kernel handler",
                    "D": "enabled in the default build flags",
                    "S": "bypassable with an information leak",
                    "A": "in-tree build option",
                },
            )
        else:
            data.update(presence="absent", reasons={"presence": "no implementation in the tree"})
        data.update(changes)
        return data

    def test_decisions_are_validated_against_their_packet(self) -> None:
        self._collect("r3")
        pkt = pipeline.load_packet(self.space, "r3", "toy", "C1a.1")
        good = self._decision(pkt, "A")
        self.assertEqual(decide.validate(good, pkt), [])
        cases = {
            "packet_sha256 does not match": {"packet_sha256": "0" * 64},
            "not in the packet": {"evidence": ["h99"]},
            "S must be an integer": {"S": 0},
            "decisive_property is required": {"decisive_property": ""},
            "differs from the computed": {"T_maintained": 3},
        }
        for expected, change in cases.items():
            with self.subTest(expected):
                errors = decide.validate(self._decision(pkt, "A", **change), pkt)
                self.assertTrue(any(expected in e for e in errors), errors)
        overridden = self._decision(
            pkt, "A", T_maintained=3, overrides={"T_maintained": "counted upstream CI activity"}
        )
        self.assertEqual(decide.validate(overridden, pkt), [])

    def test_full_run_produces_an_evaluation_that_passes_every_gate(self) -> None:
        manifest = self._collect("r4")
        root = self.tmp / "runs" / "r4"
        packets = {m: pipeline.load_packet(self.space, "r4", "toy", m) for m in manifest["packets"]}
        todo = decide.pending(root, "toy", packets)
        self.assertEqual(todo["A"], todo["B"])
        self.assertNotIn("C2b.1", todo["A"])  # the cross-reference takes no decision
        for mechanism in todo["A"]:
            for arbiter in decide.ARBITERS:
                changes = {"D": 3} if (mechanism, arbiter) == ("C1a.1", "B") else {}
                decide.write(root, self._decision(packets[mechanism], arbiter, **changes))
        result = decide.reconcile(root, "toy", packets)
        self.assertEqual(result["unresolved"], ["C1a.1"])
        self.assertEqual(result["conflicts"][0]["cells"], ["D"])
        self.assertEqual(decide.pending(root, "toy", packets)["C"], ["C1a.1"])
        decide.write(root, self._decision(packets["C1a.1"], "C", D=3))
        result = decide.reconcile(root, "toy", packets)
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(result["final"]["C1a.1"]["D"], 3)
        self.assertEqual(result["agreement"]["presence"]["exact_pct"], 100.0)

        evaluation = fill.build_evaluation(self.taxonomy, "toy", packets, result["final"])
        text = yaml_io.render_evaluation(evaluation)
        (root / "evaluation-toy.yaml").write_text(text)
        self.assertEqual(text, yaml_io.render_evaluation(yaml.safe_load(text)))
        errors = check.check_evaluation(
            self.taxonomy, self.space.catalog, root, "toy", self.space.sources, strict=True
        )
        self.assertEqual(errors, [])
        row = yaml.safe_load(text)["mechanisms"]["C1a.1"]
        self.assertEqual(
            (row["P"], row["D"], row["T_age"], row["T_maintained"], row["T"]), (1, 3, 3, 2, 2)
        )
        self.assertTrue(row["implementation"]["source_files"][0].startswith("kernel/guard.c:"))
        self.assertEqual(row["commits"][0]["description"], "kernel: add stack canary")


if __name__ == "__main__":
    unittest.main()
