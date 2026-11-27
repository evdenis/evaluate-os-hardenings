"""The configuration readers, each on a small synthetic tree.

Nothing here names a real kernel: every case is the file format itself.
"""

import dataclasses
import tempfile
import typing
import unittest
from pathlib import Path

from evalos import probes, switches
from evalos import workspace as ws
from evalos.config import bsdconf, buildcond, cpp, features, kconfig, rustcfg
from evalos.config.built import _shared_dirs, kernel_roots, vendored_built, vendored_included
from evalos.config.cond import all_of, dependence, needs, negate, sym
from evalos.config.resolve import ConfigFacts, Option, State


class ConditionTests(unittest.TestCase):
    def test_only_an_option_that_matters_counts(self) -> None:
        cond = all_of([sym("A"), negate(sym("B"))])
        off = {"A": False, "B": False}.get
        self.assertEqual(dependence(cond, "A", off), 1)
        self.assertEqual(dependence(cond, "B", off), 0)  # A is off: B changes nothing
        on = {"A": True, "B": False}.get
        self.assertEqual(dependence(cond, "B", on), -1)

    def test_an_unknown_guard_does_not_hide_an_option(self) -> None:
        cond = all_of([negate(sym("HEADER_GUARD")), sym("A")])
        self.assertEqual(dependence(cond, "A", {"A": True}.get), 1)

    def test_what_stands_in_the_way_of_a_false_condition(self) -> None:
        both_off = all_of([sym("A"), sym("B"), negate(sym("C"))])
        self.assertEqual(
            needs(both_off, True, {"A": False, "B": False, "C": False}.get), {("A", 1), ("B", 1)}
        )
        self.assertEqual(needs(both_off, True, {"A": True, "B": True, "C": True}.get), {("C", -1)})


class PreprocessorTests(unittest.TestCase):
    SOURCE = (
        "#ifndef GUARD_H\n"  # 1
        "#ifdef CONFIG_A\n"  # 2
        "int a;\n"  # 3
        "#elif IS_ENABLED(CONFIG_B) && !defined(CONFIG_C)\n"  # 4
        "int b;\n"  # 5
        "#else\n"  # 6
        "int neither;\n"  # 7
        "#endif\n"  # 8
        "#if VERSION > 3\n"  # 9
        "int versioned;\n"  # 10
        "#endif\n"  # 11
        "#endif\n"  # 12
    )

    def test_lines_carry_the_branch_they_sit_in(self) -> None:
        conds = cpp.line_conditions(self.SOURCE)
        state = {"CONFIG_A": False, "CONFIG_B": True, "CONFIG_C": False}.get
        self.assertIs(conds[2].evaluate(state), False)
        self.assertIsNone(conds[4].evaluate(state))  # true but for the unknown header guard
        self.assertEqual(dependence(conds[4], "CONFIG_B", state), 1)
        self.assertEqual(dependence(conds[4], "CONFIG_A", state), -1)
        self.assertEqual(dependence(conds[4], "CONFIG_C", state), -1)
        self.assertEqual(dependence(conds[6], "CONFIG_B", state), -1)
        self.assertEqual(conds[9].names(), {"GUARD_H"})  # a version test names no option


class KconfigTests(unittest.TestCase):
    TEXT = (
        "config ARCH_TOY\n"
        "\tdef_bool y\n"
        "\tselect HAVE_CANARY if WIDE\n"
        "\n"
        "config WIDE\n"
        "\tdef_bool y\n"
        "\n"
        "config HAVE_CANARY\n"
        "\tbool\n"
        "\n"
        "config CANARY\n"
        '\tbool "Stack canaries"\n'
        "\tdepends on HAVE_CANARY\n"
        "\tdepends on $(cc-option,-fstack-protector)\n"
        "\tdefault y\n"
        "\thelp\n"
        "\t  if you read this as an if block the parser is wrong\n"
        "\n"
        "config AUDIT\n"
        '\tbool "Audit"\n'
        "\n"
        "config LIMIT\n"
        '\tint "A limit"\n'
        "\tdefault 16\n"
        "\n"
        "choice\n"
        '\tprompt "Randomisation"\n'
        "\tdefault RAND_NONE\n"
        "config RAND_NONE\n"
        '\tbool "none"\n'
        "config RAND_FULL\n"
        '\tbool "full"\n'
        "endchoice\n"
        "\n"
        "if AUDIT\n"
        "config AUDIT_TREE\n"
        '\tbool "Audit trees"\n'
        "\tdefault y\n"
        "endif\n"
    )

    def setUp(self) -> None:
        self.index = kconfig.Index()
        self.index.add_file("Kconfig", self.TEXT)

    def test_a_prompt_makes_a_symbol_settable(self) -> None:
        self.assertTrue(self.index.symbols["CANARY"].settable)
        self.assertFalse(self.index.symbols["HAVE_CANARY"].settable)
        self.assertEqual(self.index.symbol_at("Kconfig", 14), "CANARY")
        self.assertEqual(self.index.symbol_at("Kconfig", 17), "CANARY")  # help text

    def test_defaults_dependencies_selects_and_choices(self) -> None:
        value = self.index.evaluator({})
        self.assertEqual(value("HAVE_CANARY")[0], True)  # selected
        self.assertEqual(value("CANARY")[0], True)
        self.assertEqual(value("AUDIT")[0], False)  # prompt, no default
        self.assertEqual(value("AUDIT_TREE")[0], False)  # default y inside "if AUDIT"
        self.assertEqual(value("RAND_NONE")[0], True)
        self.assertEqual(value("RAND_FULL")[0], False)
        self.assertEqual(self.index.evaluator({"AUDIT": True})("AUDIT_TREE")[0], True)

    def test_dotconfig(self) -> None:
        entries = kconfig.parse_dotconfig('CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_C="x"\n')
        self.assertEqual(entries, {"A": ("y", 1), "B": (None, 2), "C": ("x", 3)})
        self.assertTrue(kconfig.looks_like_dotconfig("# CONFIG_B is not set\n"))


class BsdTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="evalos-bsd-"))
        conf = self.root / "sys" / "arch" / "toy" / "conf"
        conf.mkdir(parents=True)
        (self.root / "sys" / "conf").mkdir()
        (conf / "std.toy").write_text("options BASE\nselect kern\n")
        (conf / "DEFAULTS").write_text("options FROM_DEFAULTS\n")
        (conf / "GENERIC").write_text(
            'include "arch/toy/conf/std.toy"\n'
            "options  SVS            # on\n"
            "options  PAX=1, ASLR\n"
            "#options KASAN          # commented out\n"
            "no options BASE\n"
            "wd0 at ata? disable\n"
            "sd0 at scsi?\n"
        )

    def test_machine_file(self) -> None:
        path = self.root / "sys/arch/toy/conf/GENERIC"
        machine = bsdconf.read_machine(self.root, path, "sys/arch/toy/conf/GENERIC")
        self.assertEqual(machine.state("SVS")[0], True)
        self.assertEqual(machine.state("ASLR")[0], True)
        self.assertEqual(machine.state("FROM_DEFAULTS")[0], True)
        self.assertEqual(
            machine.state("KASAN"), (False, "commented out in sys/arch/toy/conf/GENERIC:4")
        )
        self.assertEqual(machine.state("BASE")[0], False)  # removed again
        self.assertEqual(machine.state("NEVER")[0], False)
        self.assertIn("sd", machine.enabled)
        self.assertNotIn("wd", machine.enabled)
        self.assertIn("kern", machine.standard)
        self.assertEqual(
            machine.files[1:], ["sys/arch/toy/conf/DEFAULTS", "sys/arch/toy/conf/std.toy"]
        )

    def test_a_device_line_defines_an_option(self) -> None:
        conf = self.root / "sys/arch/toy/conf"
        (conf / "DEVICES").write_text(
            "machine toy\nident DEVICES\ncpu TOY\n"
            "device  bpf      # packet filter\n"
            "device  mlx5, crypto\n"
            "device  pf\n"
            "#device netmap\n"
            "nodevice pf\n"
            "sio0 at isa? port 0x3f8\n"
        )
        machine = bsdconf.read_machine(self.root, conf / "DEVICES", "sys/arch/toy/conf/DEVICES")
        self.assertEqual(machine.state("DEV_BPF"), (True, "set in sys/arch/toy/conf/DEVICES:4"))
        self.assertEqual(machine.state("DEV_MLX5")[0], True)
        self.assertEqual(machine.state("DEV_CRYPTO")[0], True)
        # Taken away again, never there, and not this dialect's kind of line.
        self.assertEqual(machine.state("DEV_PF"), (False, "removed in sys/arch/toy/conf/DEVICES:8"))
        self.assertEqual(machine.state("DEV_NETMAP")[0], False)
        self.assertEqual(machine.state("DEV_SIO")[0], False)
        # The attribute is the name as written, with its digits.
        self.assertIn("mlx5", machine.enabled)
        self.assertNotIn("pf", machine.enabled)
        self.assertEqual(bsdconf.device_options_on_line("device\t\tbpf\t# why"), ["DEV_BPF"])
        self.assertEqual(bsdconf.device_options_on_line("nodevice a, b"), ["DEV_A", "DEV_B"])
        self.assertEqual(bsdconf.device_options_on_line("options DEVICE_POLLING"), [])
        self.assertEqual(bsdconf.device_options_on_line("sio0 at isa?"), [])

    def test_lines_that_include_a_subsystem(self) -> None:
        path = self.root / "sys/arch/toy/conf/GENERIC"
        path.write_text(
            "pseudo-device bpf            # packet filter\n"
            "pseudo-device pty 16\n"
            "#pseudo-device nvmm          # left out\n"
            "file-system FFS, NFS\n"
            "#file-system UDF\n"
            "# file-system options follow\n"
            "device crypto\n"
            "pseudo-device l2tp3\n"
            "pseudo-device loop\n"
            "no pseudo-device loop\n"
            "sd0 at scsi?\n"
        )
        machine = bsdconf.read_machine(self.root, path, "GENERIC")
        self.assertEqual(
            machine.subsystems,
            {
                "bpf": ("pseudo-device", "bpf"),
                "pty": ("pseudo-device", "pty"),
                "nvmm": ("pseudo-device", "nvmm"),
                "ffs": ("file-system", "FFS"),
                "nfs": ("file-system", "NFS"),
                "udf": ("file-system", "UDF"),
                "l2tp3": ("pseudo-device", "l2tp3"),
                "loop": ("pseudo-device", "loop"),
            },
        )
        self.assertEqual(machine.state("bpf"), (True, "set in GENERIC:1"))
        self.assertEqual(machine.state("NFS"), (True, "set in GENERIC:4"))
        self.assertEqual(machine.state("nvmm"), (False, "commented out in GENERIC:3"))
        self.assertEqual(machine.state("UDF"), (False, "commented out in GENERIC:5"))
        self.assertEqual(machine.state("l2tp3")[0], True)  # the digit is part of the name
        self.assertEqual(machine.state("loop"), (False, "removed in GENERIC:10"))
        self.assertNotIn("options", machine.subsystems)  # prose
        self.assertNotIn("sd", machine.subsystems)  # an attachment describes the machine
        self.assertNotIn("crypto", machine.subsystems)  # drivers and subsystems alike
        self.assertIn("crypto", machine.enabled)
        self.assertEqual(bsdconf.subsystems_on_line("file-system\tFFS, NFS  # x"), ["FFS", "NFS"])
        self.assertEqual(bsdconf.subsystems_on_line("#pseudo-device nvmm # for bpf"), ["nvmm"])
        self.assertEqual(bsdconf.subsystems_on_line("# file-system options follow"), [])
        self.assertEqual(bsdconf.subsystems_on_line("device crypto"), [])
        self.assertEqual(bsdconf.subsystems_on_line("options BPF"), [])

    def test_declarations_and_file_lists(self) -> None:
        files = bsdconf.FileList()
        bsdconf.read_file_list(
            "sys/conf/files",
            "defflag opt_kasan.h KASAN\n"
            "defparam PAX ASLR\n"
            "file kern/subr_asan.c kasan\n"
            "file kern/subr_pool.c kern & !kasan needs-flag\n",
            "sys",
            files,
        )
        bsdconf.read_file_list(
            "sys/conf/files.toy",
            'kern/subr_cov.c optional kcov \\\n\tcompile-with "x"\nkern/main.c standard\n',
            "sys",
            files,
        )
        self.assertEqual(sorted(files.declared), ["ASLR", "KASAN", "PAX"])
        on = {"kern": True, "kasan": False, "kcov": False}.get
        self.assertIs(files.conditions["sys/kern/subr_asan.c"][0].evaluate(on), False)
        self.assertIs(files.conditions["sys/kern/subr_pool.c"][0].evaluate(on), True)
        self.assertEqual(files.conditions["sys/kern/subr_cov.c"][0].names(), {"kcov"})
        self.assertIs(files.conditions["sys/kern/main.c"][0].evaluate(on), True)
        self.assertEqual(
            bsdconf.read_options_list(
                "sys/conf/options", "KASAN\topt_global.h\n# x\nDDB opt_ddb.h\n"
            ),
            {"KASAN": ("sys/conf/options", 1), "DDB": ("sys/conf/options", 3)},
        )
        self.assertEqual(
            list(bsdconf.read_options_manual("share/man/man4/options.4", ".It Cd option DDB\n")),
            ["DDB"],
        )

    def test_file_lists_declare_subsystems(self) -> None:
        files = bsdconf.FileList()
        bsdconf.read_file_list(
            "sys/conf/files",
            "define bpf_filter\n"
            "defpseudo bpf: ifnet, bpf_filter\n"
            "defpseudodev crypto\n"
            "pseudo-device pf: ifnet\n"
            "deffs NFS\n"
            "device sd: disk\n"
            "file net/bpf.c bpf\n",
            "sys",
            files,
        )
        self.assertEqual(
            files.subsystems,
            {
                "bpf": ("pseudo-device", "bpf", "sys/conf/files", 2),
                "crypto": ("pseudo-device", "crypto", "sys/conf/files", 3),
                "pf": ("pseudo-device", "pf", "sys/conf/files", 4),
                "nfs": ("file-system", "NFS", "sys/conf/files", 5),
            },
        )
        self.assertEqual(files.closure({"bpf"}), {"bpf", "ifnet", "bpf_filter"})
        self.assertEqual(bsdconf.subsystems_declared_on_line("defpseudo bpf: ifnet"), ["bpf"])
        self.assertEqual(bsdconf.subsystems_declared_on_line("deffs NFS"), ["NFS"])
        self.assertEqual(bsdconf.subsystems_declared_on_line("file net/bpf.c bpf"), [])


class VendoredCodeTests(unittest.TestCase):
    """Third-party code is searched only where the kernel's own build lists
    compile it, and ranks after the kernel's own code."""

    FILES: typing.ClassVar[dict[str, str]] = {
        "sys/conf/files": (
            'include "external/bsd/drm/files.drm"\n'
            "file kern/main.c\n"
            "file kern/spectre.c\n"
            "file contrib/zlib/inflate.c zlib\n"
        ),
        "sys/external/bsd/drm/files.drm": (
            "file external/bsd/drm/dist/drm_ioctl.c drm\n"
            "file external/bsd/drm/tests/drm_test.c drm\n"
        ),
        "sys/external/bsd/drm/dist/drm_ioctl.c": (
            "#include <linux/nospec.h>\n#include <sys/systm.h>\n#include <spl/types.h>\n"
            "i = array_index_nospec(i, n);\nj = array_index_nospec(j, n);\n"
        ),
        "sys/external/bsd/drm/dist/drm_unbuilt.c": (
            '#include "drm_private.h"\ni = array_index_nospec(i, n);\n'
        ),
        "sys/external/bsd/drm/dist/drm_private.h": "int drm_private;\n",
        "sys/external/bsd/drm/include/linux/nospec.h": (
            '#include "mask.h"\nstatic inline array_index_nospec();\n'
        ),
        "sys/external/bsd/drm/include/linux/mask.h": "#define MASK(x) (x)\n",
        "sys/external/bsd/drm/include/linux/unused.h": "int unused;\n",
        "sys/external/other/include/linux/nospec.h": "/* another package's */\n",
        "sys/external/bsd/drm/os/one/spl/types.h": "typedef int one_t;\n",
        "sys/external/bsd/drm/os/two/spl/types.h": "typedef int two_t;\n",
        "sys/sys/systm.h": "void panic(void);\n",
        "sys/external/bsd/drm/tests/drm_test.c": "i = array_index_nospec(i, n);\n",
        "sys/external/orphan/files.orphan": "file gnu/tool/tool.c tool\n",
        "sys/contrib/zlib/inflate.c": "int inflate(void);\n",
        "sys/gnu/tool/tool.c": "i = array_index_nospec(i, n);\n",
        "sys/kern/main.c": "int main(void);\n",
        "sys/kern/spectre.c": "/* spectre v1 */\n",
        "external/userland/prog.c": "i = array_index_nospec(i, n);\n",
    }

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="evalos-vendored-"))
        for path, text in self.FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        self.files = sorted(self.FILES)
        self.profile = probes.load_profile(ws.PROBES_DIR, "x86_64")

    def test_nothing_is_searched_until_a_build_list_compiles_it(self) -> None:
        profile = self.profile
        self.assertTrue(profile.is_vendored("sys/external/bsd/x/y.c"))
        self.assertFalse(profile.is_vendored("sys/kern/vendor.c"))
        self.assertFalse(profile.is_vendored("lib/External/x.c"))  # the name as written
        searched = [path for path in self.files if not profile.ignored(path)]
        self.assertEqual(
            searched,
            ["sys/conf/files", "sys/kern/main.c", "sys/kern/spectre.c", "sys/sys/systm.h"],
        )

    def test_files_the_build_lists_compile(self) -> None:
        built = vendored_built(self.root, self.files, self.profile)
        # Reached by an include and by a file entry. A list that nothing
        # includes proves nothing, a test stays a test, a header is not compiled.
        self.assertEqual(
            built,
            frozenset(
                {
                    "sys/external/bsd/drm/files.drm",
                    "sys/external/bsd/drm/dist/drm_ioctl.c",
                    "sys/contrib/zlib/inflate.c",
                }
            ),
        )
        profile = dataclasses.replace(self.profile, built=built)
        for path in (
            "sys/external/bsd/drm/dist/drm_unbuilt.c",
            "sys/external/bsd/drm/include/linux/nospec.h",
            "sys/external/bsd/drm/tests/drm_test.c",
            "sys/gnu/tool/tool.c",
            "external/userland/prog.c",
        ):
            self.assertTrue(profile.ignored(path), path)
            # Somebody may still point at a line there: it is not the target.
            self.assertEqual(profile.tier(path), "excluded", path)
            self.assertFalse(profile.in_target(path), path)
        self.assertEqual(profile.tier("sys/external/bsd/drm/dist/drm_ioctl.c"), "vendored")
        self.assertTrue(profile.in_target("sys/external/bsd/drm/dist/drm_ioctl.c"))
        self.assertEqual(profile.tier("sys/kern/main.c"), "core")

        entry = probes.load_probes(ws.PROBES_DIR)["C7a.1"]

        def ranked(with_profile: probes.Profile) -> list[tuple[str, str]]:
            results = probes.run_mechanism(self.root, self.files, with_profile, entry["probes"])
            return [(hit.path, hit.tier) for hit in probes.rank_files(results)]

        self.assertEqual(ranked(self.profile), [("sys/kern/spectre.c", "core")])
        # The kernel's own file first, although the third-party one scores higher.
        self.assertEqual(
            ranked(profile),
            [
                ("sys/kern/spectre.c", "core"),
                ("sys/external/bsd/drm/dist/drm_ioctl.c", "vendored"),
            ],
        )

    def test_a_header_is_compiled_into_what_includes_it(self) -> None:
        profile = dataclasses.replace(
            self.profile, built=vendored_built(self.root, self.files, self.profile)
        )
        included = vendored_included(self.root, self.files, profile)
        # What a compiled third-party file includes, and what that includes in
        # turn. Not a header nobody includes, not one only an unbuilt file
        # includes, not the same name in another package, not the kernel's own,
        # and neither of two the include could equally mean.
        nospec, mask = (
            f"sys/external/bsd/drm/include/linux/{name}.h" for name in ("nospec", "mask")
        )
        self.assertEqual(included, frozenset({nospec, mask}))
        profile = dataclasses.replace(profile, included=included)
        for path in (nospec, mask):
            # Searched and in target, like the file that includes it.
            self.assertFalse(profile.ignored(path), path)
            self.assertEqual(profile.tier(path), "vendored", path)
            self.assertTrue(profile.in_target(path), path)
        for path in (
            "sys/external/bsd/drm/include/linux/unused.h",
            "sys/external/bsd/drm/dist/drm_private.h",
            "sys/external/other/include/linux/nospec.h",
            "sys/external/bsd/drm/os/one/spl/types.h",
            "sys/external/bsd/drm/os/two/spl/types.h",
        ):
            self.assertEqual(profile.tier(path), "excluded", path)
        # Of two files an include could mean, the one nearest the includer.
        self.assertEqual(_shared_dirs("a/b/c.c", "a/b/d/e.h"), 2)
        self.assertEqual(_shared_dirs("a/b/c.c", "x/b/c.h"), 0)


class WholeSystemTreeTests(unittest.TestCase):
    """In a tree that holds a whole system the build lists say where the
    kernel is; user programs and libraries beside it are not the target."""

    LIST: typing.ClassVar[str] = "".join(f"file kern/file{n}.c\n" for n in range(25))
    FILES: typing.ClassVar[dict[str, str]] = {
        "sys/conf/files": LIST,
        "sys/kern/file0.c": "int kernel;\n",
        "sys/lib/libkern/memcpy.c": "int kernel_library;\n",
        "sys/sys/cdefs.h": "#define __bounded__(x)\n",
        "lib/libc/stdlib/malloc.c": "int guard_pages;\n",
        "include/string.h": "void *memcpy(void *, const void *, size_t) __bounded__;\n",
        "usr.sbin/watchdogd/watchdogd.c": "int pat;\n",
        "sbin/init/init.c": "int securelevel;\n",
        "libexec/rc/rc.conf": 'kern_securelevel="-1"\n',
        "etc/rc": "sysctl kern.securelevel=1\n",
        "stand/efi/loader/main.c": "int verify;\n",
        "crypto/heimdal/appl/ftp/ftpd/ftpcmd.c": "int guard_pages;\n",
        "tests/sys/conf/files": LIST,
        "lib/conf/files": "file a.c\n",
    }

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="evalos-system-"))
        for path, text in self.FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text(text)
        self.files = sorted(self.FILES)
        self.profile = probes.load_profile(ws.PROBES_DIR, "x86_64")

    def test_the_master_file_list_marks_the_kernel(self) -> None:
        # Not a list under tests, and not a short file that happens to be called so.
        self.assertEqual(kernel_roots(self.root, self.files, self.profile), ("sys",))
        at_root = {"conf/files": self.LIST, "kern/file0.c": "int kernel;\n", "lib/a.c": "int a;\n"}
        root = Path(tempfile.mkdtemp(prefix="evalos-kernel-only-"))
        for path, text in at_root.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        self.assertEqual(kernel_roots(root, sorted(at_root), self.profile), ())
        self.assertEqual(kernel_roots(self.root, ["sys/kern/file0.c"], self.profile), ())

    def test_user_programs_and_libraries_are_not_the_target(self) -> None:
        # Without a kernel directory nothing changes: lib/ and include/ are the kernel's.
        self.assertEqual(self.profile.tier("lib/libc/stdlib/malloc.c"), "core")
        self.assertEqual(self.profile.tier("include/string.h"), "core")
        profile = dataclasses.replace(self.profile, kernel=("sys",))
        for path in (
            "lib/libc/stdlib/malloc.c",
            "include/string.h",
            "usr.sbin/watchdogd/watchdogd.c",
            "sbin/init/init.c",
        ):
            self.assertEqual(profile.tier(path), "userland", path)
            self.assertFalse(profile.in_target(path), path)
        # The kernel's own directories of the same names, and what the system
        # runs to boot or configure the kernel, stay in target.
        for path, tier in (
            ("sys/kern/file0.c", "core"),
            ("sys/lib/libkern/memcpy.c", "core"),
            ("sys/sys/cdefs.h", "core"),
            ("stand/efi/loader/main.c", "core"),
            ("libexec/rc/rc.conf", "periphery"),
            ("etc/rc", "periphery"),
        ):
            self.assertEqual(profile.tier(path), tier, path)
        # Any other directory beside the kernel is user space too …
        self.assertEqual(profile.tier("crypto/heimdal/appl/ftp/ftpd/ftpcmd.c"), "userland")
        # … but a top-level file is nobody's directory, and a file the
        # kernel's build compiles is the kernel's wherever it lies.
        self.assertEqual(profile.tier("lib"), "core")
        built = dataclasses.replace(profile, built=frozenset({"lib/libc/stdlib/malloc.c"}))
        self.assertEqual(built.tier("lib/libc/stdlib/malloc.c"), "core")

    def test_the_kernel_may_sit_deeper(self) -> None:
        profile = dataclasses.replace(self.profile, kernel=("usr/src/uts",))
        self.assertEqual(profile.tier("usr/src/lib/libc/port/gen/malloc.c"), "userland")
        self.assertEqual(profile.tier("usr/src/uts/common/os/kmem.c"), "core")
        self.assertEqual(profile.tier("usr/src/stand/boot.c"), "core")
        self.assertEqual(profile.tier("lib/other/thing.c"), "core")  # not beside the kernel

    def test_userland_hits_rank_after_the_kernel(self) -> None:
        profile = dataclasses.replace(self.profile, kernel=("sys",))
        probe = probes.Probe("C0.0", "p1", "regex", "presence", "high", "__bounded__")
        results = probes.run_mechanism(self.root, self.files, profile, [probe])
        self.assertEqual(
            [(hit.path, hit.tier, hit.in_target) for hit in probes.rank_files(results)],
            [("sys/sys/cdefs.h", "core", True), ("include/string.h", "userland", False)],
        )


class BuildFileTests(unittest.TestCase):
    def test_kbuild_rules(self) -> None:
        text = (
            "obj-y += always.o\n"
            "obj-$(CONFIG_KASAN) += kasan/\n"
            "obj-$(CONFIG_SIG) += sig.o\n"
            "sig-$(CONFIG_SIG_FORCE) += force.o\n"
            "ifeq ($(CONFIG_DEBUG),y)\n"
            "CSRCS += debug.c\n"
            "endif\n"
        )
        state = {"CONFIG_KASAN": False, "CONFIG_SIG": True, "CONFIG_SIG_FORCE": False}.get
        rules = dict(
            (stem, buildcond.object_conditions("Makefile", text, stem))
            for stem in ("always", "kasan/", "force", "debug", "absent")
        )
        self.assertIs(rules["always"][0][0].evaluate(state), True)
        self.assertEqual(rules["kasan/"][0][0].names(), {"CONFIG_KASAN"})
        self.assertEqual(rules["force"][0][0].names(), {"CONFIG_SIG", "CONFIG_SIG_FORCE"})
        self.assertEqual(rules["debug"][0][0].names(), {"CONFIG_DEBUG"})
        self.assertEqual(rules["absent"], [])

    def test_flag_lines_and_cmake_helpers(self) -> None:
        make = "ifdef CONFIG_CANARY\nflags-$(CONFIG_STRONG) += -fstack-protector-strong\nendif\n"
        self.assertEqual(
            buildcond.line_condition("Makefile", make, 2).names(),
            {"CONFIG_CANARY", "CONFIG_STRONG"},
        )
        cmake = "if(NOT CONFIG_FLAT)\nzephyr_sources_ifdef(CONFIG_CANARY\n  canary.c)\nendif()\n"
        cond = buildcond.object_conditions("CMakeLists.txt", cmake, "canary")[0][0]
        self.assertIs(cond.evaluate({"CONFIG_FLAT": True, "CONFIG_CANARY": True}.get), False)
        self.assertIs(cond.evaluate({"CONFIG_FLAT": False, "CONFIG_CANARY": True}.get), True)


class SmallFormatTests(unittest.TestCase):
    def test_cargo(self) -> None:
        text = (
            '[features]\ndefault = ["acpi", "smp"] # x\n'
            'acpi = []\nsmp = ["cpu"]\ncpu = []\npti = []\n'
        )
        known, enabled, lines = features.cargo_features(text)
        self.assertEqual(sorted(known), ["acpi", "cpu", "pti", "smp"])
        self.assertEqual(enabled, {"acpi", "smp", "cpu"})
        self.assertEqual(lines["pti"], 6)
        self.assertEqual(
            features.cargo_requested(
                '[dependencies]\nkernel = { path = "..", features = ["pti"] }\n'
            ),
            {"pti"},
        )

    def test_cmake_tables(self) -> None:
        text = (
            'config_option(KernelFast FASTPATH "fast path" DEFAULT ON)\n'
            "config_option(\n    KernelMcs KERNEL_MCS\n"
            '    "mixed (criticality) support"\n    DEFAULT OFF\n    DEPENDS "KernelFast"\n)\n'
        )
        found = {item["name"]: item for item in features.cmake_options(text)}
        self.assertEqual(found["KernelFast"]["default"], "ON")
        self.assertEqual(found["KernelMcs"]["c_name"], "CONFIG_KERNEL_MCS")
        self.assertEqual(found["KernelMcs"]["default"], "OFF")
        cache = features.cmake_cache(
            'set(KernelFast OFF CACHE BOOL "")\ninclude(${X}/base.cmake)\n'
        )
        self.assertEqual(cache["KernelFast"][0], "OFF")
        self.assertIs(features.cmake_truth("OFF"), False)

    def test_default_macros(self) -> None:
        text = (
            "#ifndef GUARD_H\n#define GUARD_H\n"
            "#ifndef configUSE_MPU\n    #define configUSE_MPU    0\n#endif\n"
            "#ifndef configCHECK\n#define configCHECK ( 2U ) /* x */\n#endif\n"
        )
        self.assertEqual(
            [(name, value) for name, value, _ in features.default_macros(text)],
            [("configUSE_MPU", "0"), ("configCHECK", "( 2U )")],
        )
        self.assertIs(features.macro_truth("0"), False)
        self.assertIs(features.macro_truth("( 2U )"), True)
        self.assertIs(features.macro_truth("01000"), True)
        self.assertIs(features.macro_truth("00"), False)
        self.assertIs(features.macro_truth("0x0"), False)
        self.assertIsNone(features.macro_truth("sizeof(x)"))

    def test_rust_cfg(self) -> None:
        text = (
            '#[cfg(feature = "pti")]\n'  # 1
            "pub fn map() {\n"  # 2
            "    work();\n"  # 3
            "}\n"  # 4
            "pub fn always() {\n"  # 5
            '    if cfg!(not(feature = "debug")) { quiet(); }\n'  # 6
            "}\n"  # 7
            '#[cfg(all(feature = "smp", target_arch = "x86_64"))]\n'  # 8
            "static CPUS: usize = 4;\n"  # 9
            "static AFTER: usize = 1;\n"  # 10
        )
        conds = rustcfg.line_conditions(text)
        self.assertEqual(conds[2].names(), {"feature:pti"})
        self.assertEqual(conds[4].names(), set())
        self.assertEqual(dependence(conds[5], "feature:debug", {}.get), -1)
        self.assertEqual(conds[8].names(), {"feature:smp"})
        self.assertEqual(conds[9].names(), set())


class FactsTests(unittest.TestCase):
    """The resolver over whole (tiny) trees, and the switch list built on it."""

    def _tree(self, files: dict[str, str]) -> Path:
        root = Path(tempfile.mkdtemp(prefix="evalos-facts-"))
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        return root

    def _facts(
        self, files: dict[str, str], baseline: list[str], arch: str = "x86_64"
    ) -> ConfigFacts:
        root = self._tree(files)
        profile = probes.load_profile(ws.PROBES_DIR, arch)
        return ConfigFacts(root, sorted(files), profile, [(name, root / name) for name in baseline])

    KCONFIG_TREE: typing.ClassVar[dict[str, str]] = {
        "Kconfig": (
            'config CANARY\n\tbool "Stack canaries"\n\tdefault y\n\n'
            'config KASAN\n\tbool "Sanitizer"\n\n'
            "config HAVE_CANARY\n\tdef_bool y\n\n"
            'config STACK_SIZE\n\tint "Stack size"\n\tdefault 4096\n'
        ),
        "kernel/Makefile": "obj-y += main.o\nobj-$(CONFIG_KASAN) += kasan.o\n",
        "kernel/main.c": (
            "#ifdef CONFIG_CANARY\nvoid __stack_chk_fail(void);\n#endif\n"
            "#if defined(CONFIG_HAVE_CANARY)\nint probe;\n#endif\nint plain;\n"
        ),
        "kernel/kasan.c": "void check(void) {}\n",
        "configs/full.config": "CONFIG_KASAN=y\n# CONFIG_CANARY is not set\n"
        + "".join(f"CONFIG_PAD{n}=y\n" for n in range(kconfig.FULL_CONFIG_ENTRIES)),
        "configs/fragment.config": "CONFIG_KASAN=y\n",
    }

    def test_a_full_configuration_states_everything(self) -> None:
        facts = self._facts(self.KCONFIG_TREE, ["configs/full.config"])
        canary = facts.option("CONFIG_CANARY")
        assert canary is not None
        self.assertEqual((canary.settable, facts.state(canary).state), (True, "off"))
        self.assertIn("not set in configs/full.config:2", facts.state(canary).why)
        self.assertFalse(_option(facts, "CONFIG_HAVE_CANARY").settable)  # no prompt
        self.assertFalse(_option(facts, "CONFIG_STACK_SIZE").settable)  # a parameter
        self.assertEqual(_state(facts, "CONFIG_HAVE_CANARY").state, "off")  # absent
        self.assertIsNone(facts.option("CONFIG_UNDECLARED"))

    def test_a_fragment_leaves_the_rest_to_declared_defaults(self) -> None:
        facts = self._facts(self.KCONFIG_TREE, ["configs/fragment.config"])
        self.assertEqual(_state(facts, "CONFIG_CANARY").state, "on")
        self.assertIn("declared default y", _state(facts, "CONFIG_CANARY").why)
        self.assertEqual(_state(facts, "CONFIG_KASAN").state, "on")
        none = self._facts(self.KCONFIG_TREE, [])
        self.assertEqual(_state(none, "CONFIG_KASAN").state, "off")

    def test_guards_and_the_switch_list(self) -> None:
        facts = self._facts(self.KCONFIG_TREE, ["configs/fragment.config"])
        self.assertEqual(
            [(g.option, g.polarity) for g in facts.guards("kernel/main.c", [2])],
            [("CONFIG_CANARY", 1)],
        )
        self.assertEqual(facts.guards("kernel/main.c", [7]), [])
        guards = facts.guards("kernel/kasan.c", [1])
        self.assertEqual([(g.option, g.polarity) for g in guards], [("CONFIG_KASAN", 1)])
        self.assertIn("build rule kernel/Makefile:2", guards[0].via)
        hits = [
            _hit("h01", "presence", "kernel/main.c", [(2, "void __stack_chk_fail(void);")]),
            _hit("h02", "presence", "kernel/main.c", [(5, "int probe;")]),
            _hit("h03", "enable", "Kconfig", [(1, "config CANARY")]),
            _hit(
                "h04", "presence", "kernel/kasan.c", [(1, "void check(void) {}")], in_target=False
            ),
        ]
        found, compiled = switches.analyse(facts, hits)
        self.assertEqual(
            [(s["sid"], s["name"], s["state"]) for s in found], [("s1", "CONFIG_CANARY", "on")]
        )
        self.assertEqual(found[0]["gates"], [{"hid": "h01", "when": "set"}])
        self.assertEqual(found[0]["named_in"], ["h03"])
        # The internal symbol gates h02 but is not offered as a switch.
        self.assertEqual(compiled["h02"][0]["option"], "CONFIG_HAVE_CANARY")
        self.assertFalse(compiled["h02"][0]["settable"])

    def test_bsd_tree(self) -> None:
        files = {
            "sys/conf/files": "defflag KASAN\nfile kern/subr_asan.c kasan\nfile kern/main.c\n",
            "sys/conf/options": "DIAGNOSTIC\topt_global.h\n",
            "sys/arch/toy/conf/GENERIC": (
                "machine toy\nident GENERIC\noptions DIAGNOSTIC\n#options KASAN\nmaxusers 8\n"
            ),
            "sys/kern/subr_asan.c": "void asan(void) {}\n",
            "sys/kern/main.c": (
                "#ifdef DIAGNOSTIC\nvoid check(void);\n#endif\n#ifndef INSECURE\nint s;\n#endif\n"
            ),
        }
        facts = self._facts(files, ["sys/arch/toy/conf/GENERIC"])
        self.assertEqual(_state(facts, "KASAN").state, "off")
        self.assertEqual(_state(facts, "DIAGNOSTIC").state, "on")
        self.assertEqual(
            [(g.option, g.polarity) for g in facts.guards("sys/kern/subr_asan.c", [1])],
            [("KASAN", 1)],
        )
        self.assertEqual(
            [(g.option, g.polarity) for g in facts.guards("sys/kern/main.c", [2])],
            [("DIAGNOSTIC", 1)],
        )
        self.assertEqual(facts.guards("sys/kern/main.c", [5]), [])  # INSECURE is not declared
        named = facts.named("sys/kern/main.c", [(1, "#ifdef DIAGNOSTIC"), (2, "DIAGNOSTIC check")])
        self.assertEqual([option.key for option in named], ["DIAGNOSTIC"])

    def test_a_subsystem_line_is_a_switch(self) -> None:
        files = {
            "sys/conf/files": (
                "defpseudo veriexec\ndefpseudo nvmm\ndeffs PUFFS\ndefine puffs: vfs\n"
                "file kern/kern_veriexec.c veriexec\n"
                "file dev/nvmm/nvmm.c nvmm\n"
                "file fs/puffs/puffs_msgif.c puffs\n"
                "file kern/main.c\n"
            ),
            "sys/conf/veriexec.config": "pseudo-device veriexec\n",
            "sys/arch/toy/conf/GENERIC": (
                "machine toy\nident GENERIC\nmaxusers 8\n"
                'include "conf/veriexec.config"\n'
                "file-system PUFFS   # with veriexec\n"
                "#pseudo-device nvmm\n"
            ),
            "sys/kern/kern_veriexec.c": "int veriexec_verify(void);\n",
            "sys/dev/nvmm/nvmm.c": "int nvmm_init(void);\n",
            "sys/fs/puffs/puffs_msgif.c": "int puffs_msgif(void);\n",
            "sys/kern/main.c": "int veriexec, nvmm; /* PUFFS */\n",
        }
        facts = self._facts(files, ["sys/arch/toy/conf/GENERIC"])

        veriexec = _option(facts, "veriexec")
        self.assertEqual(
            (veriexec.key, veriexec.settable, veriexec.declared, veriexec.text),
            ("veriexec", True, "sys/conf/files:1", "pseudo-device veriexec"),
        )
        self.assertEqual(facts.state(veriexec), State("on", "set in sys/conf/veriexec.config:1"))
        self.assertEqual(
            _state(facts, "nvmm"), State("off", "commented out in sys/arch/toy/conf/GENERIC:6")
        )
        # A file system is written in capitals on its line, in lower case in conditions.
        self.assertEqual(_option(facts, "puffs").key, "PUFFS")
        self.assertEqual(_option(facts, "PUFFS").text, "file-system PUFFS")
        self.assertEqual(_state(facts, "PUFFS").state, "on")

        def guards(path: str) -> list[tuple[str, int]]:
            return [(g.option, g.polarity) for g in facts.guards(path, [1])]

        self.assertEqual(guards("sys/kern/kern_veriexec.c"), [("veriexec", 1)])
        self.assertEqual(guards("sys/dev/nvmm/nvmm.c"), [("nvmm", 1)])
        self.assertEqual(guards("sys/fs/puffs/puffs_msgif.c"), [("PUFFS", 1)])

        def named(path: str, text: str) -> list[str]:
            return [option.key for option in facts.named(path, [(1, text)])]

        # Named by the line that includes it and by the line that declares it …
        self.assertEqual(named("sys/conf/veriexec.config", "pseudo-device veriexec"), ["veriexec"])
        self.assertEqual(
            named("sys/arch/toy/conf/GENERIC", "file-system PUFFS   # with veriexec"), ["PUFFS"]
        )
        self.assertEqual(named("sys/arch/toy/conf/GENERIC", "#pseudo-device nvmm"), ["nvmm"])
        self.assertEqual(named("sys/conf/files", "defpseudo nvmm"), ["nvmm"])
        # … and by nothing else: the name is an ordinary word in code and in paths.
        self.assertEqual(named("sys/kern/main.c", "int veriexec, nvmm; /* PUFFS */"), [])
        self.assertEqual(named("sys/conf/files", "file dev/nvmm/nvmm.c nvmm"), [])

        hits = [
            _hit("f01", "found", "sys/kern/kern_veriexec.c", [[1, "int veriexec_verify(void);"]]),
            _hit("f02", "found", "sys/conf/veriexec.config", [[1, "pseudo-device veriexec"]]),
            _hit("h01", "presence", "sys/dev/nvmm/nvmm.c", [[1, "int nvmm_init(void);"]]),
        ]
        found, compiled = switches.analyse(facts, hits)
        self.assertEqual(
            [(s["name"], s["text"], s["state"], s["named_in"]) for s in found],
            [
                ("veriexec", "pseudo-device veriexec", "on", ["f02"]),
                ("nvmm", "pseudo-device nvmm", "off", []),
            ],
        )
        self.assertEqual(compiled["h01"][0]["state"], "off")

    def test_a_device_line_sets_a_declared_option(self) -> None:
        files = {
            "sys/conf/files": "net/bpf.c optional bpf\nnet/if_gif.c optional gif\n",
            "sys/conf/options": "DEV_BPF  opt_bpf.h\nDEV_PF  opt_pf.h\n",
            "sys/toy/conf/GENERIC": (
                "cpu TOY\nident GENERIC\nmachine toy\ndevice bpf\ndevice gif\n#device pf\n"
            ),
            "sys/net/bpf.c": "int bpf_attach(void);\n",
            "sys/net/if.c": "#ifdef DEV_BPF\nint tap;\n#endif\n#ifdef DEV_PF\nint pf;\n#endif\n",
        }
        facts = self._facts(files, ["sys/toy/conf/GENERIC"])
        self.assertEqual(_state(facts, "DEV_BPF"), State("on", "set in sys/toy/conf/GENERIC:4"))
        self.assertEqual(_state(facts, "DEV_PF").state, "off")
        self.assertEqual([g.option for g in facts.guards("sys/net/if.c", [2])], ["DEV_BPF"])

        def named(text: str) -> list[str]:
            return [option.key for option in facts.named("sys/toy/conf/GENERIC", [(1, text)])]

        # The line names the option only where an options list declares one.
        self.assertEqual(named("device bpf"), ["DEV_BPF"])
        self.assertEqual(named("device gif"), [])

    def test_cargo_cmake_and_default_macro_trees(self) -> None:
        cargo = self._facts(
            {
                "Cargo.toml": '[features]\ndefault = ["smp"]\nsmp = []\npti = []\n',
                "src/pti.rs": '#[cfg(feature = "pti")]\npub fn map() {\n    x();\n}\n',
            },
            ["Cargo.toml"],
        )
        self.assertEqual(
            [(g.option, g.polarity) for g in cargo.guards("src/pti.rs", [3])], [("feature:pti", 1)]
        )
        self.assertEqual(_state(cargo, "feature:pti", "src/pti.rs").state, "off")
        self.assertEqual(_state(cargo, "feature:smp", "src/pti.rs").state, "on")

        cmake = self._facts(
            {
                "config.cmake": 'config_option(KernelPrinting PRINTING "print" DEFAULT ON)\n',
                "configs/verified.cmake": 'set(KernelPrinting OFF CACHE BOOL "")\n',
                "src/print.c": "#ifdef CONFIG_PRINTING\nvoid put(void);\n#endif\n",
            },
            ["configs/verified.cmake"],
        )
        self.assertEqual(
            [(g.option, g.polarity) for g in cmake.guards("src/print.c", [2])],
            [("KernelPrinting", 1)],
        )
        self.assertEqual(_state(cmake, "KernelPrinting").state, "off")

        macros = self._facts(
            {
                "include/defaults.h": "#ifndef configUSE_MPU\n#define configUSE_MPU 0\n#endif\n",
                "port.c": (
                    "#if ( configUSE_MPU == 1 )\nvoid wrap(void);\n#endif\n"
                    "#if configUSE_MPU\nint m;\n#endif\n"
                ),
                "Config.h": "#define configUSE_MPU 1\n",
            },
            ["Config.h"],
        )
        option = macros.option("configUSE_MPU")
        assert option is not None
        self.assertEqual((option.system, macros.state(option).state), ("cmacro", "on"))
        self.assertEqual(
            [(g.option, g.polarity) for g in macros.guards("port.c", [5])], [("configUSE_MPU", 1)]
        )


def _option(facts: ConfigFacts, name: str, near: str | None = None) -> Option:
    option = facts.option(name, near)
    assert option is not None, name
    return option


def _state(facts: ConfigFacts, name: str, near: str | None = None) -> State:
    return facts.state(_option(facts, name, near))


def _hit(hid: str, role: str, path: str, lines: list, in_target: bool = True) -> dict:
    return {
        "hid": hid,
        "role": role,
        "path": path,
        "in_target": in_target,
        "lines": [[number, text] for number, text in lines],
    }


if __name__ == "__main__":
    unittest.main()
