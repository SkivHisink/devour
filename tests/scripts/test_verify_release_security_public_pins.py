"""Public-data pins and isolated scanner smoke; never open legacy shell pins."""

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[2]
SCRIPT = SOURCE / "scripts" / "verify-release-security.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")
BLOCK = re.search(r"<<'DEVOUR_PUBLIC_PINS_PY'\n(.*?)\nDEVOUR_PUBLIC_PINS_PY\n", TEXT, re.S)
if BLOCK is None:
    raise RuntimeError("Embedded public-data pins parser is missing")
PARSER = BLOCK.group(1)
PUBLIC_PINS = SOURCE / "security" / "release-security-public-pins.json"


class PublicPinsTests(unittest.TestCase):
    def setUp(self):
        if PureWindowsPath(tempfile.gettempdir()).drive.lower() == "w:":
            self.fail("Test scratch directory must not be on W:")
        self.temporary = tempfile.TemporaryDirectory(prefix="devour-public-pins-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / "public-pins.json"
        self.pins = json.loads(PUBLIC_PINS.read_text(encoding="utf-8"))
        self.write_pins()

    def write_pins(self):
        self.path.write_text(json.dumps(self.pins), encoding="utf-8")

    def parse(self):
        return subprocess.run([sys.executable, "-I", "-c", PARSER, str(self.path)],
                              capture_output=True, text=True, timeout=10, check=False)

    def assert_rejected(self):
        result = self.parse()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "release-security public pins are missing or invalid\n")

    def test_public_pins_parse_to_exact_expected_values(self):
        result = self.parse()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [self.pins[name] for name in (
            "syftVersion", "syftBinarySha256", "grypeVersion", "grypeBinarySha256",
            "grypeDatabaseSha256", "grypeDatabaseSchema", "grypeDatabaseBuilt", "failSeverity")])

    def test_old_five_argument_mode_remains_separate(self):
        self.assertIn('if [ "$#" -ne 5 ] && [ "$#" -ne 6 ]', TEXT)
        public_branch = TEXT.split('if [ "$#" -eq 6 ]; then', 1)[1].split('\nelse\n', 1)[0]
        self.assertNotIn('. "$pins"', public_branch)
        self.assertNotIn('supply-chain-pins.env', public_branch)
        self.assertNotRegex(public_branch, r"\beval\b")

    def test_unknown_or_missing_key(self):
        self.pins["unexpected"] = "ignored values are forbidden"
        self.write_pins()
        self.assert_rejected()
        del self.pins["unexpected"]
        del self.pins["grypeDatabaseSha256"]
        self.write_pins()
        self.assert_rejected()

    def test_bad_field_values_or_shell_syntax(self):
        cases = (("schema", "wrong"), ("syftVersion", "1.50.0\nINJECT=1"),
                 ("syftVersion", "1.50.0;false"), ("grypeVersion", "$(false)"),
                 ("grypeVersion", 1), ("syftBinarySha256", "A" * 64),
                 ("grypeBinarySha256", "0" * 63), ("grypeDatabaseSha256", "x" * 64),
                 ("grypeDatabaseSchema", "v6.1.9\n"), ("grypeDatabaseBuilt", "2026-02-31T00:00:00Z"),
                 ("grypeDatabaseBuilt", "2026-08-19T06:16:13+00:00"), ("failSeverity", "critical"))
        for field, value in cases:
            with self.subTest(field=field, value=value):
                original = self.pins[field]
                self.pins[field] = value
                self.write_pins()
                self.assert_rejected()
                self.pins[field] = original

    def test_duplicate_members_and_nonstandard_json(self):
        for raw in ('{"schema":"wrong",' + json.dumps(self.pins)[1:],
                    '{"value":NaN}', '[]', '{', '"not an object"'):
            with self.subTest(raw=raw[:24]):
                self.path.write_text(raw, encoding="utf-8")
                self.assert_rejected()

    def test_missing_oversized_or_non_json_file(self):
        self.path.unlink()
        self.assert_rejected()
        self.path.write_bytes(b" " * 8193)
        self.assert_rejected()
        self.path = self.root / "public-pins.txt"
        self.write_pins()
        self.assert_rejected()

    @unittest.skipIf(os.name == "nt", "POSIX fixture scanner runs in the isolated Linux runner")
    def test_full_script_with_synthetic_tools_and_no_legacy_config(self):
        scripts = self.root / "isolated" / "scripts"
        scripts.mkdir(parents=True)
        script = scripts / SCRIPT.name
        script.write_text(TEXT, encoding="utf-8")
        self.assertFalse((scripts.parent / "security").exists())
        syft = self.root / "syft"
        syft.write_text('''#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = version ]; then printf 'Version: 1.50.0\\n'; exit 0; fi
for argument in "$@"; do
  case "$argument" in
    syft-json=*|spdx-json@2.3=*)
      printf '{"version":"1.50.0","capture-symbols":"all","sourceVersion":"%s"}\\n' "$SYFT_SOURCE_VERSION" > "${argument#*=}" ;;
  esac
done
''', encoding="utf-8")
        grype = self.root / "grype"
        grype.write_text('''#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = version ]; then printf 'Version: 0.117.0\\n'; exit 0; fi
if [ "$1" = db ]; then
  if [ "$2" = status ]; then printf 'Schema:    v6.1.9\\nBuilt:     2026-08-19T06:16:13Z\\n'; fi
  exit 0
fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = --file ]; then shift; printf '{"matches":[]}\\n' > "$1"; fi
  shift
done
''', encoding="utf-8")
        for tool in (syft, grype):
            tool.chmod(0o755)
        database = self.root / "public-synthetic-db.tar.zst"
        database.write_bytes(b"synthetic scanner database")
        for field, payload in (("syftBinarySha256", syft), ("grypeBinarySha256", grype),
                               ("grypeDatabaseSha256", database)):
            self.pins[field] = hashlib.sha256(payload.read_bytes()).hexdigest()
        self.pins["grypeDatabaseBuilt"] = "2026-08-19T06:16:13Z"
        self.write_pins()
        payload = self.root / "payload"
        payload.mkdir()
        sbom = {"spdxVersion": "SPDX-2.3", "documentDescribes": ["SPDXRef-Package-Devour"],
                "packages": [{"SPDXID": "SPDXRef-Package-Devour", "name": "Devour", "versionInfo": "0.3.0"}]}
        sbom_bytes = json.dumps(sbom).encode()
        (payload / "Devour.spdx.json").write_bytes(sbom_bytes)
        (payload / "Devour.release-materials.json").write_text(json.dumps({
            "schema": "devour.release-materials.v1", "product": "Devour", "version": "0.3.0",
            "materials": {"Devour.spdx.json": hashlib.sha256(sbom_bytes).hexdigest()}}), encoding="utf-8")
        for name in ("LICENSE", "NOTICE"):
            (payload / name).write_text("public synthetic fixture", encoding="utf-8")
        artifact = self.root / "Devour-0.3.0-synthetic.tar.gz"
        with tarfile.open(artifact, "w:gz") as archive:
            archive.add(payload, arcname="Devour-0.3.0")
        reports = self.root / "reports"
        result = subprocess.run([shutil.which("bash"), str(script), str(artifact), str(reports),
                                 str(syft), str(grype), str(database), str(self.path)],
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary_path = next(reports.glob("*.security-summary.json"))
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        self.assertEqual(summary["packageVersion"], "0.3.0")
        self.assertEqual(summary["artifactSha256"], hashlib.sha256(artifact.read_bytes()).hexdigest())
        self.assertEqual(summary["verdict"], "PASS_NO_FINDINGS_AT_OR_ABOVE_THRESHOLD")
        for path in reports.glob("*.sbom.syft.json"):
            self.assertEqual(json.loads(path.read_text())["sourceVersion"], "0.3.0")
        self.assertFalse((scripts.parent / "security").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
