"""End-to-end checks of the deterministic stages on a tiny synthetic kernel."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

import yaml
from evalos import (
    brief,
    check,
    cli,
    decide,
    fill,
    find,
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
    "kernel/guard.c": (
        "#ifdef CONFIG_STACKPROTECTOR\n"
        "void __stack_chk_fail(void) { panic(); }\nint stack_canary;\n"
        "#endif\n"
    ),
    "kernel/main.c": "int main(void) { return 0; }\n",
    "kernel/zone.c": "int zone_init(void) { return 0; }\n",
    "Makefile": "CFLAGS += -fstack-protector-strong\n",
    "Kconfig": 'config STACKPROTECTOR\n\tbool "Stack protector"\n\tdefault n\n',
    "configs/toy.config": "CONFIG_STACKPROTECTOR=y\n",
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
        cases = {
            (False, False): 3,  # no switch
            (True, True): 2,  # switch, on in the baseline
            (True, False): 1,  # switch, off
        }
        for (switch, active), wanted in cases.items():
            self.assertEqual(rules.default_state(switch, active), wanted)
        hardware = {"max": 2, "reason": "hardware-gated"}
        self.assertEqual(rules.default_state(False, False, hardware), 2)
        self.assertEqual(rules.default_state(True, False, hardware), 1)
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
        return pipeline.collect(
            self.space,
            self.taxonomy,
            "toy",
            run,
            arch="x86_64",
            baseline_config=["configs/toy.config"],
        )

    def test_collect_is_byte_reproducible(self) -> None:
        first, second = self._collect("r1"), self._collect("r2")
        self.assertEqual(first["packets_sha256"], second["packets_sha256"])
        for item in [*first["facts"], *first["packets"], *first["defaults"]]:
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

    def test_default_state_packets_carry_looked_up_facts(self) -> None:
        manifest = self._collect("r9")
        self.assertEqual(
            [(pin["path"], pin["kind"]) for pin in manifest["pins"]["baseline_config"]],
            [("configs/toy.config", "configuration fragment")],
        )
        self.assertEqual(list(manifest["defaults"]), ["D-C1a.1"])  # one per voted mechanism
        pkt = pipeline.load_packet(self.space, "r9", "toy", "D-C1a.1")
        self.assertTrue(packet.verify(pkt))
        self.assertNotIn(str(self.tmp), json.dumps(pkt))
        self.assertEqual(pkt["proposals"]["adjudicate"], ["switch", "active"])
        self.assertEqual(pkt["settings"], [])  # the toy kernel declares no run-time setting
        switch = pkt["switches"][0]
        # The option's own default is n; the baseline sets it, and that is what counts.
        self.assertEqual(
            (switch["sid"], switch["name"], switch["state"]), ("s1", "CONFIG_STACKPROTECTOR", "on")
        )
        self.assertIn("configs/toy.config:1", switch["why"])
        self.assertEqual(switch["declared"], "Kconfig:1")
        guarded = next(hit for hit in pkt["hits"] if hit["path"] == "kernel/guard.c")
        self.assertIn({"hid": guarded["hid"], "when": "set"}, switch["gates"])
        self.assertEqual(guarded["compiled"][0]["option"], "CONFIG_STACKPROTECTOR")
        presence = pipeline.load_packet(self.space, "r9", "toy", "C1a.1")
        self.assertIn(guarded["hid"], [hit["hid"] for hit in presence["hits"]])
        # Without the baseline file the declared default applies, and only the
        # default-state packet changes.
        bare = pipeline.collect(self.space, self.taxonomy, "toy", "r10", arch="x86_64")
        other = pipeline.load_packet(self.space, "r10", "toy", "D-C1a.1")
        self.assertEqual(other["switches"][0]["state"], "off")
        self.assertEqual(
            packet.evidence_digest(pipeline.load_packet(self.space, "r10", "toy", "C1a.1")),
            packet.evidence_digest(presence),
        )
        self.assertNotEqual(
            bare["defaults"]["D-C1a.1"]["sha256"], manifest["defaults"]["D-C1a.1"]["sha256"]
        )

    def test_found_lines_become_fixed_evidence(self) -> None:
        plain = self._collect("f0")

        def found(name: str, cites: dict) -> Path:
            path = self.tmp / name
            path.write_text(
                json.dumps({"schema": pipeline.FOUND_SCHEMA, "os": "toy", "mechanisms": cites})
            )
            return path

        cites = {
            "C1a.1": [
                {"path": "Makefile", "line": 1, "text": "-fstack-protector-strong", "part": 1},
                {"path": "kernel/main.c", "line": 1, "part": 3},
            ],
            # Nothing matches, so the rules would settle it as absent unseen.
            "C1a.2": [{"path": "kernel/main.c", "line": 1}],
        }
        runs = []
        for run, order in (
            ("f1", cites),
            ("f2", {key: value[::-1] for key, value in cites.items()}),
        ):
            runs.append(
                pipeline.collect(
                    self.space,
                    self.taxonomy,
                    "toy",
                    run,
                    arch="x86_64",
                    baseline_config=["configs/toy.config"],
                    found=found(f"found-{run}.json", order),
                )
            )
        first, second = runs
        # The order of the cites does not matter; the file is an input like any other.
        self.assertEqual(first["packets"]["C1a.1"]["sha256"], second["packets"]["C1a.1"]["sha256"])
        self.assertNotEqual(
            first["packets"]["C1a.1"]["sha256"], plain["packets"]["C1a.1"]["sha256"]
        )
        # A found line in the evaluated target sends such a mechanism to the vote …
        self.assertEqual(
            (plain["packets"]["C1a.2"]["rule"], plain["packets"]["C1a.2"]["confidence"]),
            ("R-P0-NONE", "certain"),
        )
        reopened = first["packets"]["C1a.2"]
        self.assertEqual(
            (reopened["rule"], reopened["confidence"], reopened["presence"], reopened["found"]),
            ("R-P0-FOUND", "vote", "absent", 1),
        )
        self.assertIn("D-C1a.2", first["defaults"])
        # … a found line outside it does not.
        elsewhere = pipeline.collect(
            self.space,
            self.taxonomy,
            "toy",
            "f5",
            arch="x86_64",
            baseline_config=["configs/toy.config"],
            found=found("found-f5.json", {"C1a.2": [{"path": "arch/other/guard.c", "line": 1}]}),
        )
        self.assertEqual(
            elsewhere["packets"]["C1a.2"]["sha256"], plain["packets"]["C1a.2"]["sha256"]
        )
        self.assertEqual(first["pins"]["found"]["path"], "found-f1.json")
        pkt = pipeline.load_packet(self.space, "f1", "toy", "C1a.1")
        self.assertTrue(packet.verify(pkt))
        shown = [hit for hit in pkt["hits"] if hit["role"] == packet.FOUND]
        self.assertEqual([hit["hid"] for hit in shown], ["f01", "f02"])
        self.assertEqual(pkt["hits"][0]["hid"], "f01")  # found lines come first
        self.assertEqual(shown[0]["lines"], [[1, "CFLAGS += -fstack-protector-strong"]])
        self.assertEqual([hit["parts"] for hit in shown], [[1], [3]])
        self.assertIn("pointed at by a reader of the tree, for part 1", brief.render(pkt))
        self.assertEqual(pkt["excerpts"][0]["hid"], "f01")
        # What the rules propose does not change: a found line is evidence, not a verdict.
        before = pipeline.load_packet(self.space, "f0", "toy", "C1a.1")
        self.assertEqual(pkt["proposals"], before["proposals"])
        self.assertIn("pointed at by a reader of the tree", brief.render(pkt))
        default = pipeline.load_packet(self.space, "f1", "toy", "D-C1a.1")
        self.assertIn("f01", [hit["hid"] for hit in default["hits"]])
        self.assertIn("[found, for part 1]", brief.render(default))
        # Files are taken part by part: the best file of each part before a second of any.
        many = [{"path": "Makefile", "line": 1, "part": 1}] + [
            {"path": path, "line": 1, "part": part}
            for part, path in ((1, "Kconfig"), (2, "kernel/main.c"), (2, "kernel/guard.c"))
        ]
        many.append({"path": "Makefile", "line": 1, "part": 2})  # the same line, for a later part
        profile = probes.load_profile(ws.PROBES_DIR, "x86_64", [])
        order = [hit["path"] for hit in packet.found_hits(self.repo, profile, many)]
        self.assertEqual(order, ["Kconfig", "kernel/guard.c", "Makefile", "kernel/main.c"])
        self.assertEqual(packet.found_hits(self.repo, profile, many[::-1])[0]["path"], "Kconfig")
        # A default-state packet also shows the files that say what controls the
        # mechanism when its own packet had no room for them.
        paths = ["Kconfig", "Makefile", "arch/other/guard.c", "configs/toy.config"]
        paths += ["kernel/guard.c", "kernel/main.c", "kernel/zone.c"]
        crowd = [{"path": path, "line": 1, "part": 1} for path in paths]
        for index in (0, 4, 6):  # the first is shown anyway, the seventh does not fit
            crowd[index]["control"] = True
        crowd.append({"path": "configs/toy.config", "line": 1, "part": 3, "control": True})
        self.assertEqual(len(packet.found_hits(self.repo, profile, crowd)), packet.FOUND_FILES)
        extra = packet.control_hits(self.repo, profile, crowd)
        self.assertEqual(
            [(hit["hid"], hit["path"], hit["parts"]) for hit in extra],
            [("f07", "kernel/zone.c", [1])],
        )
        self.assertEqual(packet.control_hits(self.repo, profile, crowd[::-1]), extra)
        with mock.patch.object(packet, "FOUND_FILES", 3):  # by the part they control
            self.assertEqual(
                [
                    (hit["hid"], hit["path"])
                    for hit in packet.control_hits(self.repo, profile, crowd)
                ],
                [
                    ("f04", "kernel/guard.c"),
                    ("f05", "kernel/zone.c"),
                    ("f06", "configs/toy.config"),
                ],
            )
        unmarked = [{k: v for k, v in cite.items() if k != "control"} for cite in crowd]
        self.assertEqual(packet.control_hits(self.repo, profile, unmarked), [])
        manifests = {
            run: pipeline.collect(
                self.space,
                self.taxonomy,
                "toy",
                run,
                arch="x86_64",
                baseline_config=["configs/toy.config"],
                found=found(f"found-{run}.json", {"C1a.1": cites}),
            )
            for run, cites in (("f3", crowd), ("f4", unmarked))
        }
        # The mechanism's own packet shows the same either way; only the
        # default-state packet gains the file.
        own = [pipeline.load_packet(self.space, run, "toy", "C1a.1") for run in ("f3", "f4")]
        self.assertEqual(packet.evidence_digest(own[0]), packet.evidence_digest(own[1]))
        shown = {
            run: [
                hit["hid"]
                for hit in pipeline.load_packet(self.space, run, "toy", "D-C1a.1")["hits"]
                if hit["role"] == packet.FOUND
            ]
            for run in manifests
        }
        # (The third found file is code for another architecture: not restated.)
        self.assertEqual(shown["f4"], ["f01", "f02", "f04", "f05", "f06"])
        self.assertEqual(shown["f3"], [*shown["f4"], "f07"])
        # Nor is a line in what the search never reads, a test here: it is
        # shown in the mechanism's packet, marked as outside the target.
        aside = found("found-f6.json", {"C1a.1": [{"path": "tests/guard_test.c", "line": 1}]})
        pipeline.collect(
            self.space,
            self.taxonomy,
            "toy",
            "f6",
            arch="x86_64",
            baseline_config=["configs/toy.config"],
            found=aside,
        )
        hit = pipeline.load_packet(self.space, "f6", "toy", "C1a.1")["hits"][0]
        self.assertEqual(
            (hit["hid"], hit["path"], hit["tier"], hit["in_target"]),
            ("f01", "tests/guard_test.c", "excluded", False),
        )
        default = pipeline.load_packet(self.space, "f6", "toy", "D-C1a.1")
        self.assertNotIn("f01", [hit["hid"] for hit in default["hits"]])
        # A cite the tree does not bear out is refused.
        for bad in (
            {"path": "kernel/main.c", "line": 1, "text": "not on that line"},
            {"path": "kernel/main.c", "line": 99},
            {"path": "kernel/absent.c", "line": 1},
        ):
            with self.assertRaises(SystemExit):
                pipeline.collect(
                    self.space,
                    self.taxonomy,
                    "toy",
                    "bad",
                    arch="x86_64",
                    found=found("found-bad.json", {"C1a.1": [bad]}),
                )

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

    def _default(self, pkt: dict, slot: str, **changes) -> dict:
        data = {
            "schema": decide.SCHEMA,
            "os": "toy",
            "id": pkt["key"]["id"],
            "arbiter": slot,
            "packet_sha256": pkt["sha256"],
            "switch": "s1",
            "active": True,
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

    def test_default_state_answers_are_closed(self) -> None:
        self._collect("r11")
        pkt = pipeline.load_packet(self.space, "r11", "toy", "D-C1a.1")
        self.assertEqual(decide.validate(self._default(pkt, "v1"), pkt), [])
        by_hit = self._default(pkt, "v1", switch=pkt["hits"][0]["hid"])
        self.assertEqual(decide.validate(by_hit, pkt), [])  # a run-time setting shown in a hit
        cases = {
            "switch must be null, the id of a listed switch": {"switch": "s9"},
            "active must be true or false": {"active": None},
            "active must be null": {"switch": None},
            "gap must be one of": {"gap": "more"},
        }
        for expected, change in cases.items():
            with self.subTest(expected):
                errors = decide.validate(self._default(pkt, "v1", **change), pkt)
                self.assertTrue(any(expected in e for e in errors), errors)
        cells = {
            2: self._default(pkt, "v1"),
            1: self._default(pkt, "v1", active=False),
            3: self._default(pkt, "v1", switch=None, active=None),
        }
        for wanted, answer in cells.items():
            self.assertEqual(decide.resolved_cells(answer, pkt), {"D": wanted})
        capped = {
            **pkt,
            "mechanism": {**pkt["mechanism"], "default_cap": {"max": 2, "reason": "x"}},
        }
        self.assertEqual(decide.resolved_cells(cells[3], capped), {"D": 2})

    def test_votes_are_aggregated_without_a_tie_breaker(self) -> None:
        self._collect("r6")
        pkt = pipeline.load_packet(self.space, "r6", "toy", "C1a.1")
        default = pipeline.load_packet(self.space, "r6", "toy", "D-C1a.1")
        here = self._answer(pkt, "v1")
        gone = self._answer(pkt, "v3", present=False, switch=None, baseline_on=None)
        switched = self._default(default, "v1")  # D=2
        always = self._default(default, "v2", switch=None, active=None)  # D=3

        settled = decide.settle_default(default, [switched, always, switched])
        self.assertEqual((settled["D"], settled["switch"]["name"]), (2, "CONFIG_STACKPROTECTOR"))
        self.assertEqual(settled["switch"]["state"], "on")
        self.assertEqual(decide.settle_default(default, [always, always, switched])["D"], 3)
        self.assertNotIn("switch", decide.settle_default(default, [always, always, switched]))

        cells = decide.settle_mechanism(pkt, [here, here, gone], None, settled)
        self.assertEqual(
            (cells["presence"], cells["D"], cells["S"], cells["A"]), ("present", 2, 2, 2)
        )
        with self.assertRaises(LookupError):  # present, but nobody was asked about D
            decide.settle_mechanism(pkt, [here, here, here], None)
        cells = decide.settle_mechanism(pkt, [here, gone, gone], None, settled)
        self.assertEqual((cells["presence"], cells["rule"]), ("absent", "R-P0-VOTE"))
        self.assertNotIn("D", cells)
        # An even split falls back on the rule's proposal (present, here).
        self.assertEqual(
            decide.settle_mechanism(pkt, [here, gone], None, settled)["presence"], "present"
        )
        # The surface does not exist: not applicable, whatever was voted.
        surfaced = {**pkt, "surface": {"fact": "kernel-heap", "answer": None}}
        for votes in ([gone, gone, here], [here, here, here]):
            cells = decide.settle_mechanism(surfaced, votes, {"answer": "no"}, settled)
            self.assertEqual((cells["presence"], cells["rule"]), ("na", "R-NA-SURFACE"))
        cells = decide.settle_mechanism(surfaced, [here, here, gone], {"answer": "yes"}, settled)
        self.assertEqual((cells["presence"], cells["fact"]), ("present", "kernel-heap"))

        fact = {"proposals": {"fact": {"answer": None, "rule": "R-FACT-VOTE"}}}
        yes, no = {"answer": "yes"}, {"answer": "no"}
        self.assertEqual(decide.settle_fact(fact, [no, no, no])["answer"], "no")
        self.assertEqual(decide.settle_fact(fact, [no, yes, no])["answer"], "yes")

    def test_default_state_is_asked_only_of_what_may_be_present(self) -> None:
        self._collect("r8")
        root = self.tmp / "runs" / "r8"
        _, items = pipeline.load_items(self.space, "r8", "toy")
        slots = decide.slots_for(3)
        self.assertEqual(decide.pending(root, "toy", items, slots)["v1"], ["C1a.1", "D-C1a.1"])
        gone = self._answer(items["C1a.1"], "v1", present=False, switch=None, baseline_on=None)
        for slot in slots:
            decide.write(root, {**gone, "arbiter": slot})
        self.assertEqual(decide.pending(root, "toy", items, slots)["v1"], [])
        result = decide.reconcile(root, "toy", items, slots)
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(result["cells"]["C1a.1"]["presence"], "absent")

    def test_full_run_produces_an_evaluation_that_passes_every_gate(self) -> None:
        manifest = self._collect("r4")
        root = self.tmp / "runs" / "r4"
        _, items = pipeline.load_items(self.space, "r4", "toy")
        slots = decide.slots_for(3)
        todo = decide.pending(root, "toy", items, slots)
        # Everything else was settled by rule.
        self.assertEqual(todo["v1"], ["C1a.1", "D-C1a.1"])
        self.assertEqual(todo["v1"], todo["v3"])
        # Presence and default-state packets have different instructions.
        self.assertEqual(
            decide.batches(items, {"C1a.1": 100, "D-C1a.1": 50}), [["C1a.1"], ["D-C1a.1"]]
        )
        self.assertEqual(decide.reconcile(root, "toy", items, slots)["unresolved"], ["C1a.1"])

        pkt, default = items["C1a.1"], items["D-C1a.1"]
        strip = lambda answer: {k: v for k, v in answer.items() if k != "schema"}  # noqa: E731
        answers = [strip(self._answer(pkt, slot)) for slot in slots]
        for slot, answer in zip(slots, answers, strict=True):
            outcome = decide.submit(root, "toy", slot, items, [answer])
            self.assertEqual((outcome["stored"], outcome["problems"]), (["C1a.1"], {}))
        rejected = decide.submit(root, "toy", "v1", items, [{**answers[0], "gap": "all"}])
        self.assertIn("C1a.1", rejected["problems"])
        # Present, so now its default state is owed.
        self.assertEqual(decide.reconcile(root, "toy", items, slots)["unresolved"], ["D-C1a.1"])
        self.assertEqual(decide.pending(root, "toy", items, slots)["v2"], ["D-C1a.1"])

        defaults = [strip(self._default(default, slot)) for slot in slots]
        defaults[1].update(switch=None, active=None)
        briefs = {"presence": "brief-p", "default": "brief-d"}
        for slot, answer in zip(slots, defaults, strict=True):
            outcome = decide.submit(root, "toy", slot, items, [answer], briefs)
            self.assertEqual((outcome["stored"], outcome["problems"]), (["D-C1a.1"], {}))
        stored = decide.load(root, "toy", "v1", "D-C1a.1")
        assert stored is not None
        self.assertEqual(stored["brief_sha256"], "brief-d")

        result = decide.reconcile(root, "toy", items, slots)
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(result["cells"]["C1a.1"]["D"], 2)
        self.assertEqual(result["cells"]["C1a.1"]["switch"]["name"], "CONFIG_STACKPROTECTOR")
        self.assertEqual(result["agreement"]["presence"]["exact_pct"], 100.0)
        self.assertEqual(result["unanimous"]["D"]["unanimous_pct"], 0.0)
        self.assertEqual([item["id"] for item in result["split"]], ["D-C1a.1"])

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
        self.assertIn(
            "CONFIG_STACKPROTECTOR (on in the", row["implementation"]["config_options"][0]
        )
        self.assertIn("switch: CONFIG_STACKPROTECTOR", row["rationale"])
        self.assertEqual(row["commits"][0]["description"], "kernel: add stack canary")
        self.assertIn("target x86_64", yaml.safe_load(text)["default_config"])

        # The same votes in another order give the same bytes: the YAML
        # depends on the settled cells only.
        again = decide.reconcile(root, "toy", items, ("v3", "v1", "v2"))
        self.assertEqual(
            text,
            yaml_io.render_evaluation(
                fill.build_evaluation(self.taxonomy, "toy", items, again["cells"], manifest)
            ),
        )

        # Answers carry over to another run when the evidence shown is the
        # same, and not when the instructions for that kind of packet changed.
        self._collect("r7")
        _, later = pipeline.load_items(self.space, "r7", "toy")
        later["D-C1a.1"]["pins"]["review_date"] = "2026-02-02"
        later["D-C1a.1"]["sha256"] = packet.digest(
            {k: v for k, v in later["D-C1a.1"].items() if k != "sha256"}
        )
        self.assertNotEqual(later["D-C1a.1"]["sha256"], items["D-C1a.1"]["sha256"])
        other = self.tmp / "runs" / "r7"
        for slot, answer in zip(slots, answers, strict=True):
            decide.submit(root, "toy", slot, items, [answer], briefs)
        changed = {"presence": "brief-p", "default": "brief-d2"}
        outcome = decide.import_answers(root, items, other, "toy", later, slots, changed)
        self.assertEqual(outcome, {"imported": 3, "stale": 3})  # presence only
        outcome = decide.import_answers(root, items, other, "toy", later, slots, briefs)
        self.assertEqual(outcome, {"imported": 3, "stale": 0})
        self.assertEqual(decide.reconcile(other, "toy", later, slots)["cells"]["C1a.1"]["D"], 2)
        carried = decide.load(other, "toy", "v1", "D-C1a.1")
        assert carried is not None
        self.assertEqual(carried["carried_from"], items["D-C1a.1"]["sha256"])

        # Two runs of one vote each: they differ exactly where the votes do.
        report = stability.measure(self.taxonomy, root, "toy", items, manifest, 1, slots)
        self.assertEqual(report["pairs_compared"], 3)
        self.assertLess(report["identical_pct_min"], 100.0)
        self.assertEqual(set(report["unstable_cells"]), {"C1a.1.D", "C1a.1.A"})

    # -- finders ---------------------------------------------------------------

    def _cli(self, *args: str) -> str:
        out = io.StringIO()
        base = ["--catalog", str(self.space.catalog), "--sources", str(self.space.sources)]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = cli.main([*base, "--runs", str(self.space.runs), *args])
        self.assertEqual(status, 0, out.getvalue())
        return out.getvalue()

    @staticmethod
    def _part(number: int, lines: tuple = (), control: tuple = ()) -> dict:
        return {"part": number, "found": bool(lines), "lines": [*lines], "control": [*control]}

    CANARY: ClassVar[dict] = {"path": "kernel/guard.c", "line": 2, "text": "__stack_chk_fail(void)"}
    FLAG: ClassVar[dict] = {"path": "Makefile", "line": 1, "text": "-fstack-protector-strong"}
    OPTION: ClassVar[dict] = {"path": "Kconfig", "line": 1, "text": "config STACKPROTECTOR"}
    STATE: ClassVar[dict] = {
        "path": "configs/toy.config",
        "line": 1,
        "text": "CONFIG_STACKPROTECTOR=y",
    }

    def test_a_finder_is_given_a_frozen_task_and_its_cites_are_checked(self) -> None:
        manifest = self._collect("n2")
        root = self.tmp / "runs" / "n2"
        _, items = pipeline.load_items(self.space, "n2", "toy")
        with self.assertRaises(SystemExit):  # no round has started
            find.task(root, "toy", "n2", "f1", 1, "evalos")
        # Every mechanism the search matched anything for: what goes to the
        # vote, and what is absent only because its matches are out of target.
        elsewhere = json.loads(json.dumps(items))
        elsewhere["C1a.2"]["proposals"]["presence"]["rule"] = find.OUT_OF_TARGET
        first = find.start_first(root, "toy", self.repo, manifest, elsewhere)
        self.assertEqual(first["rows"], ["C1a.1", "C1a.2"])  # not C2a.1: nothing matched
        self.assertEqual(first["batches"], [["C1a.1", "C1a.2"]])
        self.assertEqual(first["parts"], {"C1a.1": 3, "C1a.2": 2})
        self.assertEqual(first["finders"], ["f1", "f2"])
        # A round starts once; what it gave out does not change afterwards.
        self.assertEqual(find.start_first(root, "toy", self.repo, manifest, items), first)
        self.assertEqual([(f, b) for f, b, _ in find.pending(root, "toy")], [("f1", 1), ("f2", 1)])
        self.assertEqual(find.split(list("abcdefg")), [list("abc"), list("de"), list("fg")])
        self.assertEqual(find.split([]), [])

        text = find.task(root, "toy", "n2", "f1", 1, "evalos")
        assert text is not None
        self.assertIn(str(find.BRIEF), text)
        self.assertNotIn(str(find.BRIEF_SECOND), text)
        self.assertIn("- parts to report: 3", text)
        self.assertIn(f"- source tree (read-only): {self.repo.resolve()}", text)
        self.assertIn("`configs/toy.config` (configuration fragment)", text)
        self.assertIn("`arch/other/guard.c` [NOT in target]", text)
        self.assertIn("`CONFIG_STACKPROTECTOR`", text)
        self.assertIn("in the baseline: on", text)
        self.assertIn("evalos find submit toy --run n2 --finder f1 --batch 1 --file", text)
        # Starting points only: nothing of what the rules propose.
        self.assertNotIn("R-P1-HIGH", text)
        self.assertNotIn("rule proposal", text)

        part = self._part
        good = {
            "id": "C1a.1",
            "parts": [part(1, (self.CANARY,), (self.OPTION, self.STATE)), part(2), part(3)],
            "note": "No stack-limit register, no sentinel under kernel/.",
        }
        nothing = {"id": "C1a.2", "parts": [part(1), part(2)], "note": "kernel/: no guard page."}
        cases = {
            "does not contain your text": {**self.CANARY, "text": "not on that line"},
            "that text is on line 2": {**self.CANARY, "line": 3},
            "has 1 lines, not a line 9": {"path": "kernel/main.c", "line": 9, "text": "int main"},
            "no file `kernel/absent.c`": {**self.CANARY, "path": "kernel/absent.c"},
            "is not a path inside the tree": {**self.CANARY, "path": "../toy/kernel/guard.c"},
            "quote at least 8 characters": {**self.CANARY, "text": "void"},
            "exactly path, line, text": {"path": "kernel/guard.c", "line": 2},
        }
        for expected, cite in cases.items():
            with self.subTest(expected):
                bad = {**good, "parts": [part(1, (cite,)), part(2), part(3)]}
                errors = find.submit(root, "toy", "f1", 1, [bad, nothing])
                self.assertTrue(any(expected in e for e in errors), errors)
        shapes = {
            "needs at least one line": [{**part(1), "found": True}, part(2), part(3)],
            "has empty lists": [{**part(1, (self.CANARY,)), "found": False}, part(2), part(3)],
            "at most 3 lines": [part(1, (self.CANARY,) * 4), part(2), part(3)],
            "parts must list parts 1 to 3": [part(1, (self.CANARY,)), part(2)],
        }
        for expected, parts in shapes.items():
            with self.subTest(expected):
                errors = find.submit(root, "toy", "f1", 1, [{**good, "parts": parts}, nothing])
                self.assertTrue(any(expected in e for e in errors), errors)
        self.assertIn("one JSON array of 2", find.submit(root, "toy", "f1", 1, [good])[0])
        # A batch is stored whole or not at all.
        self.assertIsNone(find.load_answer(root, "toy", "f1", "C1a.2"))

        self.assertEqual(find.submit(root, "toy", "f1", 1, [good, nothing]), [])
        self.assertIsNone(find.task(root, "toy", "n2", "f1", 1, "evalos"))  # answered
        with self.assertRaises(SystemExit):  # the other finder has not answered
            find.write_found(root, "toy")
        both = part(1, (self.FLAG, self.CANARY), (self.OPTION,))
        other = {**good, "parts": [both, part(2), part(3)]}
        self.assertEqual(find.submit(root, "toy", "f2", 1, [other, nothing]), [])
        self.assertEqual(find.pending(root, "toy"), [])
        stored = find.load_answer(root, "toy", "f2", "C1a.1")
        assert stored is not None
        self.assertEqual(
            (stored["finder"], stored["batch"], stored["task_sha256"], stored["brief_sha256"]),
            ("f2", 1, first["tasks"]["C1a.1"], find.brief_hashes(find.FIRST)),
        )

        # The found file: every line once per part, with what anybody said of it.
        path, said = find.write_found(root, "toy")
        self.assertEqual(path.name, "found-1.json")
        self.assertIn("lines for 1 of 2 mechanisms, 4 lines", said)
        found = json.loads(path.read_text())
        self.assertEqual((found["schema"], found["os"]), (pipeline.FOUND_SCHEMA, "toy"))
        self.assertEqual(
            found["mechanisms"],
            {
                "C1a.1": [
                    {**self.CANARY, "part": 1},
                    {**self.OPTION, "part": 1, "control": True},
                    {**self.STATE, "part": 1, "control": True},
                    {**self.FLAG, "part": 1},
                ]
            },
        )
        # An answer is tied to the instructions it was given under.
        with mock.patch.object(find, "brief_hashes", return_value=["changed"]):
            self.assertEqual(len(find.pending(root, "toy")), 2)

        # Where a packet has no room, an earlier file gives way to a new one.
        paths = ["Kconfig", "Makefile", "configs/toy.config", "kernel/guard.c", "kernel/main.c"]
        base = {"C1a.1": [{"path": p, "line": 1, "part": 1} for p in [*paths, "kernel/zone.c"]]}
        late = {"C1a.1": [{"path": "tests/guard_test.c", "line": 1, "part": 1}]}
        merged, dropped = find.overlay(base, late, self.repo)
        self.assertEqual(dropped, 1)
        self.assertEqual([cite["path"] for cite in merged["C1a.1"]], ["tests/guard_test.c", *paths])
        early = {"C1a.1": [{"path": "arch/other/guard.c", "line": 1, "part": 1}]}
        self.assertEqual(find.overlay(base, early, self.repo)[1], 0)  # there is room

    def test_finders_and_a_second_look_within_one_run(self) -> None:
        self._collect("n1")
        root = self.tmp / "runs" / "n1"
        part = self._part
        said = self._cli("find", "status", "toy", "--run", "n1")
        self.assertIn("no finder round has started", said)
        launch = json.loads(self._cli("find", "prompts", "toy", "--run", "n1"))
        self.assertEqual(
            [(item["finder"], item["batch"], item["mechanisms"]) for item in launch],
            [("f1", 1, ["C1a.1"]), ("f2", 1, ["C1a.1"])],
        )
        self.assertIn("find task toy --run n1 --finder f1 --batch 1", launch[0]["prompt"])
        said = self._cli("find", "task", "toy", "--run", "n1", "--finder", "f2", "--batch", "1")
        self.assertIn("You are an independent finder", said)
        answer = {
            "id": "C1a.1",
            "parts": [part(1, (self.CANARY,), (self.OPTION,)), part(2), part(3)],
            "note": "",
        }
        # A line may be quoted with the tab it starts with, written as it is.
        tabbed = {"path": "Kconfig", "line": 3, "text": "\tdefault n"}
        with_tab = {
            **answer,
            "parts": [part(1, (self.CANARY,), (self.OPTION, tabbed)), part(2), part(3)],
        }
        for finder in ("f1", "f2"):
            draft = find.draft_path(root, "toy", finder, 1)
            if finder == "f1":
                draft.write_text(json.dumps([with_tab]).replace("\\t", "\t"))
                self.assertIn("\t", draft.read_text())
            else:
                draft.write_text(json.dumps([answer]))
            where = ["--finder", finder, "--batch", "1", "--file", str(draft)]
            said = self._cli("find", "submit", "toy", "--run", "n1", *where)
            self.assertEqual(said.strip(), "ok")
        self.assertIn("0 batches pending", self._cli("find", "status", "toy", "--run", "n1"))

        # The lines become evidence: the run is collected again with them.
        before, _ = pipeline.load_items(self.space, "n1", "toy")
        said = self._cli("find", "apply", "toy", "--run", "n1")
        self.assertIn("2 packets changed and take new answers: C1a.1 D-C1a.1", said)
        manifest, items = pipeline.load_items(self.space, "n1", "toy")
        self.assertEqual(manifest["pins"]["found"]["path"], "found-1.json")
        self.assertEqual(manifest["packets"]["C1a.2"], before["packets"]["C1a.2"])  # untouched
        self.assertEqual(manifest["pins"]["baseline_config"], before["pins"]["baseline_config"])
        shown = [hit for hit in items["C1a.1"]["hits"] if hit["role"] == packet.FOUND]
        self.assertEqual(
            [(hit["path"], hit["parts"]) for hit in shown],
            [("Kconfig", [1]), ("kernel/guard.c", [1])],
        )
        self.assertIn("nothing to collect", self._cli("find", "apply", "toy", "--run", "n1"))

        # A second look follows the votes, for what they settled as absent.
        with self.assertRaises(SystemExit):
            self._cli("find", "second", "toy", "--run", "n1")
        gone = self._answer(items["C1a.1"], "v1", present=False, switch=None, baseline_on=None)
        for slot in decide.slots_for(3):
            decide.write(root, {**gone, "arbiter": slot})
        said = self._cli("find", "second", "toy", "--run", "n1")
        self.assertIn("second look: 1 mechanisms the run settled as absent, 1 batches: C1a.1", said)
        second = find.require_round(root, "toy", find.SECOND)
        self.assertEqual(second["finders"], ["s1"])
        self.assertEqual(
            second["reported"], {"C1a.1": [["Kconfig", 1], ["Kconfig", 3], ["kernel/guard.c", 2]]}
        )
        self.assertEqual(second["second_look_of"]["present_votes"], {"C1a.1": 0})
        self.assertEqual([(f, b) for f, b, _ in find.pending(root, "toy")], [("s1", 1)])
        text = find.task(root, "toy", "n1", "s1", 1, "evalos")
        assert text is not None
        self.assertIn(str(find.BRIEF_SECOND), text)
        self.assertIn("## Already reported, and judged not to show the mechanism", text)
        self.assertIn("- `kernel/guard.c`:2 — `__stack_chk_fail(void)` (for part 1)", text)
        self.assertIn("`config STACKPROTECTOR` (for part 1; as what controls it)", text)
        # The search hits are still the starting points; the found lines are listed once.
        self.assertEqual(text.count("`kernel/guard.c` [in target]"), 1)

        again = {**answer, "parts": [part(1, (self.CANARY,)), part(2), part(3)]}
        errors = find.submit(root, "toy", "s1", 1, [again])
        self.assertTrue(any("was already reported" in e for e in errors), errors)
        fresh = {"path": "kernel/zone.c", "line": 1, "text": "int zone_init(void)"}
        new = {**answer, "parts": [part(1), part(2), part(3, (fresh,))]}
        self.assertEqual(find.submit(root, "toy", "s1", 1, [new]), [])
        said = self._cli("find", "apply", "toy", "--run", "n1")
        self.assertIn("the second look added lines to 1 of 1 mechanisms", said)
        self.assertIn("2 packets changed and take new answers: C1a.1 D-C1a.1", said)
        manifest, items = pipeline.load_items(self.space, "n1", "toy")
        self.assertEqual(manifest["pins"]["found"]["path"], "found-2.json")
        shown = [hit["path"] for hit in items["C1a.1"]["hits"] if hit["role"] == packet.FOUND]
        self.assertEqual(shown, ["Kconfig", "kernel/zone.c", "kernel/guard.c"])
        # The votes given on the earlier evidence no longer apply to this packet.
        slots = decide.slots_for(3)
        self.assertEqual(decide.pending(root, "toy", items, slots)["v1"], ["C1a.1", "D-C1a.1"])
        # A run has one second look.
        self.assertEqual(find.start_second(root, "toy", manifest, items, {}), second)


if __name__ == "__main__":
    unittest.main()
