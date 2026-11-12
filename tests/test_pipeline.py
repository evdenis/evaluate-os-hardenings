"""End-to-end checks of the deterministic stages on a tiny synthetic kernel."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml
from evalos import (
    check,
    decide,
    fill,
    history,
    packet,
    pipeline,
    probes,
    rules,
    stability,
    yaml_io,
)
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

    def test_an_unknown_architecture_is_an_error(self) -> None:
        with self.assertRaises(SystemExit):
            probes.load_profile(ws.PROBES_DIR, "toy")

    def test_paths_are_tiered_from_the_architecture_alone(self) -> None:
        cases = {
            "x86_64": {
                "kernel/sched.c": "core",
                "arch/x86/mm/fault.c": "core",
                "arch/Kconfig": "core",
                "arch/arm64/mm/fault.c": "other-arch",
                "arch/um/kernel/trap.c": "other-arch",
                "sys/arch/amd64/amd64/trap.c": "core",
                "sys/arch/i386/i386/trap.c": "other-arch",
                "sys/arm64/arm64/pmap.c": "other-arch",
                "src/arch/x86/64/kernel/vspace.c": "core",
                "src/arch/x86/32/kernel/vspace.c": "other-arch",
                "drivers/iommu/iommu.c": "periphery",
                "lib/posix/options/mmap.c": "core",
            },
            "armv8.0-a": {
                "src/arch/arm/64/kernel/vspace.c": "core",
                "src/arch/arm/32/kernel/vspace.c": "other-arch",
                "src/arch/arm/armv/armv7-a/cache.c": "other-arch",
                "include/arch/arm/arch/64/mode/machine.h": "core",
                "include/arch/arm/arch/machine.h": "core",
                "libsel4/sel4_arch_include/aarch64/sel4/types.h": "core",
                "libsel4/sel4_arch_include/ia32/sel4/types.h": "other-arch",
                "src/plat/imx8m-evk/config.cmake": "platform",
                "src/plat/zynqmp/config.cmake": "core",  # a baseline path of this profile
            },
            "armv7-m": {
                "arch/cortex-m/src/mpu.rs": "core",
                "arch/cortex-m4/src/lib.rs": "core",
                "arch/cortex-m0/src/lib.rs": "other-arch",
                "arch/riscv/src/pmp.rs": "other-arch",
                "arch/arm/core/cortex_a_r/fault.c": "other-arch",
                "arch/arm/core/mmu/arm_mmu.c": "other-arch",
                "arch/arm/core/mpu/arm_mpu.c": "core",
                "chips/sam4l/src/mpu.rs": "platform",
                "boards/components/src/lib.rs": "core",
                "boards/Makefile.common": "core",
                "kernel/src/process.rs": "core",
            },
        }
        for arch, paths in cases.items():
            baseline = ["src/plat/zynqmp"] if arch == "armv8.0-a" else []
            profile = probes.load_profile(ws.PROBES_DIR, arch, baseline)
            for path, tier in paths.items():
                with self.subTest(arch=arch, path=path):
                    self.assertEqual(profile.tier(path), tier)

    def test_probe_hits_are_flagged_and_ranked_stably(self) -> None:
        profile = probes.load_profile(ws.PROBES_DIR, "x86_64")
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
        self.assertEqual(
            (proposal["value"], proposal["rule"], proposal["confidence"]),
            ("present", "R-P1-HIGH", "vote"),
        )

    def test_presence_rules(self) -> None:
        profile = probes.load_profile(ws.PROBES_DIR, "armv7-m")
        tax = {"name": "x"}
        self.assertEqual(
            rules.propose_presence({"xref_target": "C1a.1"}, {}, profile, [])["value"], "xref"
        )
        missing = rules.propose_presence(tax, {"requires_hw": ["mmu"]}, profile, [])
        self.assertEqual(
            (missing["value"], missing["missing_hw"], missing["confidence"]),
            ("na", ["mmu"], "certain"),
        )
        nothing = rules.propose_presence(tax, {"equivalents": ["a"]}, profile, [])
        self.assertEqual((nothing["rule"], nothing["confidence"]), ("R-P0-NONE", "certain"))
        self.assertFalse(rules.needs_adjudication(nothing))
        no_surface = rules.propose_presence(
            tax,
            {"language_safe": {"S": 2}},
            profile,
            [],
            surface={"fact": "kernel-heap", "answer": "no"},
            memory_safe=True,
        )
        self.assertEqual((no_surface["value"], no_surface["rule"]), ("na", "R-NA-SURFACE"))
        open_surface = rules.propose_presence(
            tax, {}, profile, [], surface={"fact": "kernel-heap", "answer": None}
        )
        self.assertEqual((open_surface["value"], open_surface["fact"]), ("absent", "kernel-heap"))
        by_language = rules.propose_presence(
            tax, {"language_safe": {"S": 2}}, profile, [], memory_safe=True
        )
        self.assertEqual(
            (by_language["value"], by_language["rule"], by_language["D"], by_language["S"]),
            ("present", "R-P1-LANG", 3, 2),
        )
        self.assertEqual(
            rules.propose_presence(tax, {"language_safe": {"S": 2}}, profile, [])["value"],
            "absent",
        )

    def test_scores_follow_from_closed_answers(self) -> None:
        self.assertEqual(
            [rules.default_state(*case) for case in ((False, False), (True, True), (True, False))],
            [3, 2, 1],
        )
        self.assertEqual(rules.strength({}), 2)
        self.assertEqual(rules.strength({"strength": 3}), 3)
        self.assertEqual([rules.depth(d) for d in (1, 2, 3)], [2, 2, 3])

    def test_every_mechanism_is_defined_without_naming_a_system(self) -> None:
        catalogue = probes.load_probes(ws.PROBES_DIR)
        systems = (
            "linux|openbsd|freebsd|netbsd|fuchsia|zircon|hurd|redox|fiasco|plan ?9|freertos|"
            "zephyr|contiki|nuttx|tock|sel4"
        )
        for mechanism, entry in catalogue.items():
            with self.subTest(mechanism):
                text = entry.get("definition") or ""
                self.assertGreater(len(text), 40)
                self.assertIsNone(__import__("re").search(systems, text, flags=2))

    # -- collect → decide → fill → check -------------------------------------

    def _collect(self, run: str) -> dict:
        return pipeline.collect(self.space, self.taxonomy, "toy", run, arch="x86_64")

    def test_collect_is_byte_reproducible(self) -> None:
        first, second = self._collect("r1"), self._collect("r2")
        self.assertEqual(first["packets_sha256"], second["packets_sha256"])
        for item in [*first["facts"], *first["packets"]]:
            one = pipeline.packet_path(self.tmp / "runs" / "r1", "toy", item).read_bytes()
            two = pipeline.packet_path(self.tmp / "runs" / "r2", "toy", item).read_bytes()
            self.assertEqual(one, two)
        pkt = pipeline.load_packet(self.space, "r1", "toy", "C1a.1")
        self.assertTrue(packet.verify(pkt))
        self.assertNotIn(str(self.tmp), json.dumps(pkt))
        self.assertEqual(pkt["proposals"]["T_age"]["value"], 3)
        self.assertEqual(pkt["history"]["maintenance"]["commits"], 2)
        self.assertEqual(pkt["proposals"]["adjudicate"], ["presence", "D"])
        self.assertEqual(pkt["proposals"]["S"], {"value": 2, "rule": "R-S-NOMINAL"})
        self.assertIn("canaries", pkt["mechanism"]["definition"])
        self.assertTrue(pkt["excerpts"])
        # Nothing but the catalogue's definition and the tree: no reference
        # scores, no notes about other systems.
        self.assertNotIn("peers", pkt)
        self.assertNotIn("scoring_notes", pkt["mechanism"])

    def test_collect_settles_what_needs_no_judgement(self) -> None:
        manifest = self._collect("r5")
        rules_used = {key: item["rule"] for key, item in manifest["packets"].items()}
        self.assertEqual(rules_used["C1a.2"], "R-P0-NONE")
        self.assertEqual(rules_used["C2b.1"], "R-XREF")
        self.assertEqual(manifest["packets"]["C1a.2"]["adjudicate"], [])
        self.assertEqual(manifest["facts"]["F-kernel-heap"]["answer"], "no")
        self.assertEqual(manifest["facts"]["F-c-string-surface"]["answer"], "yes")
        self.assertFalse(manifest["tree"]["memory-safe-language"]["value"])

    def test_collect_refuses_a_dirty_tree_and_a_missing_baseline(self) -> None:
        with self.assertRaises(SystemExit):
            pipeline.collect(
                self.space, self.taxonomy, "toy", "bad", arch="x86_64", baseline=["boards/none"]
            )
        (self.repo / "kernel/main.c").write_text("int changed;\n")
        try:
            with self.assertRaises(SystemExit):
                self._collect("bad")
        finally:
            git(self.repo, "checkout", "--", "kernel/main.c")

    def _answer(self, pkt: dict, slot: str, **changes) -> dict:
        hit = next(h for h in pkt["hits"] if h["in_target"] and h["role"] == "presence")["hid"]
        switch = next(h for h in pkt["hits"] if h["in_target"] and h["role"] == "enable")["hid"]
        data = {
            "schema": decide.SCHEMA,
            "os": "toy",
            "id": pkt["key"]["id"],
            "arbiter": slot,
            "packet_sha256": pkt["sha256"],
            "present": True,
            "evidence": [hit],
            "switch": switch,
            "baseline_on": True,
            "gap": "none",
        }
        data.update(changes)
        return data

    def test_answers_are_validated_against_their_packet(self) -> None:
        self._collect("r3")
        pkt = pipeline.load_packet(self.space, "r3", "toy", "C1a.1")
        self.assertEqual(decide.validate(self._answer(pkt, "v1"), pkt), [])
        off_target = next(h for h in pkt["hits"] if not h["in_target"])["hid"]
        cases = {
            "packet_sha256 does not match": {"packet_sha256": "0" * 64},
            "not in the packet": {"evidence": ["h99"]},
            "at least one hit that is in target": {"evidence": [off_target]},
            "baseline_on must be true or false": {"baseline_on": None},
            "baseline_on must be null": {"switch": None},
            "switch must be null or the id": {"switch": "h99"},
            "gap must be one of": {"gap": "more"},
            "takes no further answers": {"present": False},
        }
        for expected, change in cases.items():
            with self.subTest(expected):
                errors = decide.validate(self._answer(pkt, "v1", **change), pkt)
                self.assertTrue(any(expected in e for e in errors), errors)
        absent = self._answer(pkt, "v1", present=False, switch=None, baseline_on=None)
        self.assertEqual(decide.validate(absent, pkt), [])
        settled = pipeline.load_packet(self.space, "r3", "toy", "C1a.2")
        self.assertTrue(
            any("settled by rule" in e for e in decide.validate({"id": "C1a.2"}, settled))
        )

    def test_votes_are_aggregated_without_a_tie_breaker(self) -> None:
        self._collect("r6")
        pkt = pipeline.load_packet(self.space, "r6", "toy", "C1a.1")
        always = self._answer(pkt, "v1", switch=None, baseline_on=None)  # D=3
        usual = self._answer(pkt, "v2")  # D=2
        gone = self._answer(pkt, "v3", present=False, switch=None, baseline_on=None)
        cells = decide.settle_mechanism(pkt, [always, usual, usual], None)
        self.assertEqual(
            (cells["presence"], cells["D"], cells["S"], cells["A"]), ("present", 2, 2, 2)
        )
        cells = decide.settle_mechanism(pkt, [always, always, usual], None)
        self.assertEqual((cells["D"], cells["A"]), (3, 3))
        # A switch cited in ordinary source is not a switch.
        in_source = next(h for h in pkt["hits"] if h["path"] == "kernel/guard.c")["hid"]
        self.assertFalse(decide.shows_switch(pkt, in_source))
        self.assertTrue(decide.shows_switch(pkt, usual["switch"]))
        loose = self._answer(pkt, "v1", switch=in_source)
        self.assertEqual(decide.resolved_cells(loose, pkt)["D"], 3)
        cells = decide.settle_mechanism(pkt, [usual, gone, gone], None)
        self.assertEqual((cells["presence"], cells["rule"]), ("absent", "R-P0-VOTE"))
        self.assertNotIn("D", cells)
        # An even split falls back on the rule's proposal (present, here).
        self.assertEqual(decide.settle_mechanism(pkt, [usual, gone], None)["presence"], "present")
        # The surface does not exist: not applicable, whatever was voted.
        surfaced = {**pkt, "surface": {"fact": "kernel-heap", "answer": None}}
        for votes in ([gone, gone, usual], [usual, usual, usual]):
            cells = decide.settle_mechanism(surfaced, votes, {"answer": "no"})
            self.assertEqual((cells["presence"], cells["rule"]), ("na", "R-NA-SURFACE"))
        cells = decide.settle_mechanism(surfaced, [usual, usual, gone], {"answer": "yes"})
        self.assertEqual((cells["presence"], cells["fact"]), ("present", "kernel-heap"))

        fact = {"proposals": {"fact": {"answer": None, "rule": "R-FACT-VOTE"}}}
        yes, no = {"answer": "yes"}, {"answer": "no"}
        self.assertEqual(decide.settle_fact(fact, [no, no, no])["answer"], "no")
        self.assertEqual(decide.settle_fact(fact, [no, yes, no])["answer"], "yes")

    def test_full_run_produces_an_evaluation_that_passes_every_gate(self) -> None:
        manifest = self._collect("r4")
        root = self.tmp / "runs" / "r4"
        _, items = pipeline.load_items(self.space, "r4", "toy")
        slots = decide.slots_for(3)
        todo = decide.pending(root, "toy", items, slots)
        self.assertEqual(todo["v1"], ["C1a.1"])  # everything else was settled by rule
        self.assertEqual(todo["v1"], todo["v3"])
        self.assertEqual(decide.batches(items, {"C1a.1": 100}), [["C1a.1"]])
        self.assertEqual(decide.reconcile(root, "toy", items, slots)["unresolved"], ["C1a.1"])

        pkt = items["C1a.1"]
        answers = [
            {key: value for key, value in self._answer(pkt, slot).items() if key != "schema"}
            for slot in slots
        ]
        answers[1].update(switch=None, baseline_on=None)
        for slot, answer in zip(slots, answers, strict=True):
            outcome = decide.submit(root, "toy", slot, items, [answer])
            self.assertEqual((outcome["stored"], outcome["problems"]), (["C1a.1"], {}))
        rejected = decide.submit(root, "toy", "v1", items, [{**answers[0], "gap": "all"}])
        self.assertIn("C1a.1", rejected["problems"])

        result = decide.reconcile(root, "toy", items, slots)
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(result["cells"]["C1a.1"]["D"], 2)
        self.assertEqual(result["agreement"]["presence"]["exact_pct"], 100.0)
        self.assertEqual(result["unanimous"]["D"]["unanimous_pct"], 0.0)
        self.assertEqual([item["id"] for item in result["split"]], ["C1a.1"])

        evaluation = fill.build_evaluation(self.taxonomy, "toy", items, result["cells"], manifest)
        text = yaml_io.render_evaluation(evaluation)
        (root / "evaluation-toy.yaml").write_text(text)
        self.assertEqual(text, yaml_io.render_evaluation(yaml.safe_load(text)))
        errors = check.check_evaluation(
            self.taxonomy, self.space.catalog, root, "toy", self.space.sources, strict=True
        )
        self.assertEqual(errors, [])
        row = yaml.safe_load(text)["mechanisms"]["C1a.1"]
        self.assertEqual(
            (row["P"], row["D"], row["S"], row["A"], row["T_age"], row["T_maintained"], row["T"]),
            (1, 2, 2, 2, 3, 2, 2),
        )
        self.assertTrue(row["implementation"]["source_files"][0].startswith("kernel/guard.c:"))
        self.assertEqual(row["commits"][0]["description"], "kernel: add stack canary")
        self.assertIn("target x86_64", yaml.safe_load(text)["default_config"])

        # The same votes in another order, and a different majority vote text,
        # give the same bytes: the YAML depends on the settled cells only.
        again = decide.reconcile(root, "toy", items, ("v3", "v1", "v2"))
        self.assertEqual(
            text,
            yaml_io.render_evaluation(
                fill.build_evaluation(self.taxonomy, "toy", items, again["cells"], manifest)
            ),
        )

        # Answers carry over to another run when the evidence shown is the
        # same, and not when the arbiters' instructions changed.
        self._collect("r7")
        _, later = pipeline.load_items(self.space, "r7", "toy")
        later["C1a.1"]["pins"]["review_date"] = "2026-02-02"
        later["C1a.1"]["sha256"] = packet.digest(
            {k: v for k, v in later["C1a.1"].items() if k != "sha256"}
        )
        self.assertNotEqual(later["C1a.1"]["sha256"], items["C1a.1"]["sha256"])
        other = self.tmp / "runs" / "r7"
        for slot, answer in zip(slots, answers, strict=True):
            decide.submit(root, "toy", slot, items, [answer], "brief-1")
        outcome = decide.import_answers(root, items, other, "toy", later, slots, "brief-2")
        self.assertEqual(outcome, {"imported": 0, "stale": 3})
        outcome = decide.import_answers(root, items, other, "toy", later, slots, "brief-1")
        self.assertEqual(outcome, {"imported": 3, "stale": 0})
        self.assertEqual(decide.reconcile(other, "toy", later, slots)["cells"]["C1a.1"]["D"], 2)
        carried = decide.load(other, "toy", "v1", "C1a.1")
        assert carried is not None
        self.assertEqual(carried["carried_from"], items["C1a.1"]["sha256"])

        # Two runs of one vote each: they differ exactly where the votes do.
        report = stability.measure(self.taxonomy, root, "toy", items, manifest, 1, slots)
        self.assertEqual(report["pairs_compared"], 3)
        self.assertLess(report["identical_pct_min"], 100.0)
        self.assertEqual(set(report["unstable_cells"]), {"C1a.1.D", "C1a.1.A"})


if __name__ == "__main__":
    unittest.main()
