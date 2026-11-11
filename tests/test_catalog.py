import json
import unittest

import jsonschema
import yaml
from evalos import catalog, scoring_core, workspace

TAXONOMY = """\
mechanisms:
  C1a.1:
    category: C1
    name: "one"
    os_hints:
      linux: "CONFIG_X"
      tock: "P=0 — nothing"

  # banner
  C1a.2:
    category: C1
    os_hints:
      linux: "y"
    scoring_notes: "kept"
"""

DOC = """\
# Title

## 1. Keep

text

### 1.1 Sub

sub text

## 2. Drop

gone

### 2.1 Also gone

```
## not a heading
```

## 3. Keep too

tail
"""


class SnapshotTransformTests(unittest.TestCase):
    def test_hints_are_emptied_and_everything_else_survives(self) -> None:
        stripped = catalog.strip_os_hints(TAXONOMY)
        self.assertNotIn("CONFIG_X", stripped)
        self.assertNotIn("P=0", stripped)
        self.assertIn("# banner", stripped)
        data = yaml.safe_load(stripped)
        self.assertEqual(data["mechanisms"]["C1a.1"]["os_hints"], {})
        self.assertEqual(data["mechanisms"]["C1a.2"]["scoring_notes"], "kept")
        catalog._verify_stripped(TAXONOMY, stripped)

    def test_extract_takes_a_section_with_its_subsections(self) -> None:
        text = catalog.extract_sections(DOC, ("## 1. Keep",))
        self.assertIn("sub text", text)
        self.assertNotIn("gone", text)
        with self.assertRaises(SystemExit):
            catalog.extract_sections(DOC, ("## 9. Missing",))

    def test_drop_removes_a_section_with_its_subsections(self) -> None:
        text = catalog.drop_sections(DOC, ("## 2. Drop",))
        self.assertNotIn("gone", text)
        self.assertNotIn("not a heading", text)
        self.assertIn("sub text", text)
        self.assertIn("tail", text)

    def test_schema_accepts_any_os_id(self) -> None:
        schema = json.dumps({"properties": {"os": {"enum": ["linux"]}}})
        out = json.loads(catalog.generalise_evaluation_schema(schema))
        self.assertEqual(
            out["properties"]["os"], {"type": "string", "pattern": catalog.OS_ID_PATTERN}
        )


class ShippedCatalogTests(unittest.TestCase):
    """The snapshot committed with the skill is intact and self-consistent."""

    def setUp(self) -> None:
        self.dir = workspace.DEFAULT_CATALOG

    def test_files_match_the_manifest(self) -> None:
        self.assertEqual(catalog.verify_integrity(self.dir), [])

    def test_taxonomy_is_valid_and_leaks_no_hints(self) -> None:
        taxonomy = scoring_core.load_taxonomy(self.dir / "taxonomy.yaml")
        manifest = catalog.load_manifest(self.dir)
        self.assertEqual(scoring_core.validate_taxonomy(taxonomy, manifest["category_counts"]), [])
        self.assertTrue(all(m["os_hints"] == {} for m in taxonomy["mechanisms"].values()))
        schema = json.loads((self.dir / "schema" / "taxonomy.schema.json").read_text())
        jsonschema.Draft202012Validator(schema).validate(taxonomy)

    def test_strength_guide_names_no_reviewed_profiles(self) -> None:
        text = (self.dir / "strength.md").read_text(encoding="utf-8")
        self.assertNotIn("## 11.", text)
        self.assertNotIn("| Mechanism/profile |", text)


if __name__ == "__main__":
    unittest.main()
