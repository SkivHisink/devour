"""Exercise only the embedded public-metadata parser; never load supply-chain pins."""

import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[2]
SCRIPT = SOURCE / "scripts" / "verify-release-security.sh"
TEXT = SCRIPT.read_text(encoding="utf-8")
BLOCK = re.search(r"<<'DEVOUR_PACKAGE_VERSION_PY'\n(.*?)\nDEVOUR_PACKAGE_VERSION_PY\n", TEXT, re.S)
if BLOCK is None:
    raise RuntimeError("Release-security embedded package-version parser is missing")
PARSER = BLOCK.group(1)


class ReleaseSecurityVersionTests(unittest.TestCase):
    def setUp(self):
        if PureWindowsPath(tempfile.gettempdir()).drive.lower() == "w:":
            self.fail("Test scratch directory must not be on W:")
        self.temporary = tempfile.TemporaryDirectory(prefix="devour-security-version-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.materials_path = self.root / "Devour.release-materials.json"
        self.sbom_path = self.root / "Devour.spdx.json"
        self.sbom = {
            "spdxVersion": "SPDX-2.3",
            "documentDescribes": ["SPDXRef-Package-Devour"],
            "packages": [{"name": "Devour", "SPDXID": "SPDXRef-Package-Devour",
                          "versionInfo": "0.3.0"}],
        }
        self.materials = {"schema": "devour.release-materials.v1", "product": "Devour",
                          "version": "0.3.0", "materials": {}}

    def write_documents(self):
        sbom_bytes = json.dumps(self.sbom).encode("utf-8")
        self.sbom_path.write_bytes(sbom_bytes)
        self.materials["materials"] = {"Devour.spdx.json": hashlib.sha256(sbom_bytes).hexdigest()}
        self.materials_path.write_text(json.dumps(self.materials), encoding="utf-8")

    def parse(self):
        # Running the extracted Python body cannot source or inspect the .env file.
        return subprocess.run([sys.executable, "-I", "-c", PARSER,
                               str(self.materials_path), str(self.sbom_path)],
                              capture_output=True, text=True, timeout=10, check=False)

    def assert_rejected(self):
        result = self.parse()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr,
                         "release-security package version metadata is missing, invalid or inconsistent\n")

    def test_current_older_and_future_artifact_versions(self):
        for version in ("0.2.0", "0.3.0", "1.0.0", "12.34.567"):
            with self.subTest(version=version):
                self.materials["version"] = version
                self.sbom["packages"][0]["versionInfo"] = version
                self.write_documents()
                result = self.parse()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, version + "\n")

    def test_both_scans_and_summary_use_validated_version(self):
        self.assertEqual(TEXT.count('SYFT_SOURCE_VERSION="$package_version"'), 2)
        self.assertNotRegex(TEXT, r"SYFT_SOURCE_VERSION=[0-9]")
        self.assertIn('"packageVersion": "$package_version"', TEXT)
        self.assertLess(TEXT.index("DEVOUR_PACKAGE_VERSION_PY\n)"), TEXT.index('"$syft" scan'))
        self.assertIn('if [ "$#" -ne 5 ]', TEXT)

    def test_wrong_manifest_identity(self):
        for field, value in (("schema", "devour.release-materials.v2"), ("product", "Other")):
            with self.subTest(field=field):
                original = self.materials[field]
                self.materials[field] = value
                self.write_documents()
                self.assert_rejected()
                self.materials[field] = original

    def test_missing_or_noncanonical_version(self):
        for value in (None, 3, True, "", "0.3", "00.3.0", "0.03.0", "0.3.00", "0.3.0.0",
                      "v0.3.0", "0.3.0-dev", "0.3.0+build", "0.3.0\n", "0.3.0\"injected",
                      "1" * 33 + ".0.0"):
            with self.subTest(value=value):
                self.materials["version"] = value
                self.write_documents()
                self.assert_rejected()

    def test_manifest_and_spdx_version_mismatch(self):
        self.sbom["packages"][0]["versionInfo"] = "0.2.0"
        self.write_documents()
        self.assert_rejected()

    def test_spdx_hash_mismatch(self):
        self.write_documents()
        self.sbom_path.write_text(json.dumps(self.sbom) + "\n", encoding="utf-8")
        self.assert_rejected()

    def test_missing_hash(self):
        self.write_documents()
        self.materials["materials"] = {}
        self.materials_path.write_text(json.dumps(self.materials), encoding="utf-8")
        self.assert_rejected()

    def test_duplicate_root_package(self):
        for item in (dict(self.sbom["packages"][0]), {"name": "Devour", "SPDXID": "other"},
                     {"name": "Other", "SPDXID": "SPDXRef-Package-Devour"}):
            with self.subTest(item=item):
                self.sbom["packages"].append(item)
                self.write_documents()
                self.assert_rejected()
                self.sbom["packages"].pop()

    def test_invalid_spdx_structure(self):
        for field, value in (("spdxVersion", "SPDX-3.0"), ("documentDescribes", []),
                             ("packages", None), ("packages", []), ("packages", ["invalid"]),
                             ("packages", [{"name": "Other", "SPDXID": "SPDXRef-Package-Devour"}])):
            with self.subTest(field=field, value=value):
                original = self.sbom[field]
                self.sbom[field] = value
                self.write_documents()
                self.assert_rejected()
                self.sbom[field] = original

    def test_duplicate_json_members_rejected_in_both_documents(self):
        for path in (self.materials_path, self.sbom_path):
            with self.subTest(path=path.name):
                self.write_documents()
                raw = path.read_text(encoding="utf-8")
                path.write_text('{"duplicate": 1, "duplicate": 2,' + raw[1:], encoding="utf-8")
                self.assert_rejected()

    def test_invalid_json_utf8_and_constants(self):
        for content in (b"not json", b"[]", b"\xff", b'{"value": NaN}', b'{"value": Infinity}'):
            with self.subTest(content=content):
                self.write_documents()
                self.materials_path.write_bytes(content)
                self.assert_rejected()

    def test_missing_documents(self):
        for path in (self.materials_path, self.sbom_path):
            with self.subTest(path=path.name):
                self.write_documents()
                path.unlink()
                self.assert_rejected()

    def test_oversize_documents(self):
        for path in (self.materials_path, self.sbom_path):
            with self.subTest(path=path.name):
                self.write_documents()
                path.write_bytes(b" " * 1048577)
                self.assert_rejected()

    def test_literal_control_in_hash_bound_spdx_is_rejected(self):
        self.sbom["packages"][0]["comment"] = "upstream; bundled license"
        self.write_documents()
        raw = self.sbom_path.read_bytes().replace(b"upstream; bundled", b"upstream,\n bundled")
        self.sbom_path.write_bytes(raw)
        self.materials["materials"]["Devour.spdx.json"] = hashlib.sha256(raw).hexdigest()
        self.materials_path.write_text(json.dumps(self.materials), encoding="utf-8")
        self.assert_rejected()

    def run_cmake(self, body):
        cmake = shutil.which("cmake")
        self.assertIsNotNone(cmake, "Focused release-metadata tests require CMake")
        fixture = self.root / "fixture.cmake"
        preamble = ('cmake_minimum_required(VERSION 3.25)\n'
                    f'include("{SOURCE.as_posix()}/cmake/MobileTunnelBackendPins.cmake")\n'
                    f'include("{SOURCE.as_posix()}/cmake/ProtocolEnginePins.cmake")\n'
                    f'include("{SOURCE.as_posix()}/cmake/ReleaseMetadata.cmake")\n')
        fixture.write_text(preamble + body, encoding="utf-8")
        result = subprocess.run([cmake, "-P", str(fixture)], cwd=self.root,
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_generator_escapes_every_package_string_and_preserves_list_entries(self):
        self.run_cmake(r'''
set(payload [==[semicolon; quote" slash\ unbalanced[ controls:]==])
foreach(code RANGE 1 31)
    string(ASCII ${code} control)
    string(APPEND payload "${control}")
endforeach()
_devour_spdx_package(package "${payload}" "${payload}" "${payload}"
    "${payload}" "${payload}" "${payload}")
list(APPEND entries "${package}" "${package}")
list(JOIN entries ",\n" joined)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/escaped.json" "[${joined}]")
''')
        packages = json.loads((self.root / "escaped.json").read_text(encoding="utf-8"))
        expected = 'semicolon; quote" slash\\ unbalanced[ controls:' + "".join(map(chr, range(1, 32)))
        self.assertEqual(len(packages), 2)
        for package in packages:
            for field in ("SPDXID", "name", "versionInfo", "licenseConcluded", "licenseDeclared",
                          "downloadLocation", "comment"):
                self.assertEqual(package[field], expected)

    def test_generated_platform_metadata_passes_strict_artifact_parser(self):
        self.run_cmake('''
set(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED 1)
set(DEVOUR_WINDOWS_AMNEZIAWG_TUNNEL_CONFIGURED 1)
set(DEVOUR_WINDOWS_HYSTERIA_CONFIGURED 1)
set(DEVOUR_WINDOWS_XRAY_CONFIGURED 1)
set(DEVOUR_WINDOWS_OPENVPN_CONFIGURED 1)
set(DEVOUR_LINUX_AMNEZIAWG_CONFIGURED 1)
set(DEVOUR_LINUX_HYSTERIA_CONFIGURED 1)
set(DEVOUR_LINUX_XRAY_CONFIGURED 1)
set(DEVOUR_LINUX_OPENVPN_CONFIGURED 1)
set(DEVOUR_ANDROID_WIREGUARD_CANDIDATE_CONFIGURED 1)
set(DEVOUR_ANDROID_AMNEZIAWG_CANDIDATE_CONFIGURED 1)
set(DEVOUR_ANDROID_SING_BOX_CANDIDATE_CONFIGURED 1)
set(DEVOUR_APPLE_PACKET_ENGINES_CANDIDATE_CONFIGURED 1)
set(DEVOUR_MOBILE_OPENVPN3_CONFIGURED 1)
foreach(platform IN ITEMS windows linux android apple)
    devour_generate_release_metadata(
        OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${platform}"
        SOURCE_DIRECTORY "''' + SOURCE.as_posix() + '''"
        PLATFORM "${platform}" ARCHITECTURE test-arch VERSION 0.3.0
        QT_VERSION 6.11.0 SOURCE_DATE_EPOCH 1786233600 PRODUCTION_RUNTIME 1)
endforeach()
''')
        for platform in ("windows", "linux", "android", "apple"):
            with self.subTest(platform=platform):
                self.materials_path = self.root / platform / "Devour.release-materials.json"
                self.sbom_path = self.root / platform / "Devour.spdx.json"
                result = self.parse()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "0.3.0\n")
                packages = json.loads(self.sbom_path.read_text(encoding="utf-8"))["packages"]
                for package in packages:
                    if package["name"] == "WireGuardNT":
                        self.assertEqual(package["comment"],
                                         "Exact upstream-signed prebuilt DLL; bundled license is "
                                         "LicenseRef-WireGuardNT-Prebuilt")
                    if package["name"] == "OpenVPN":
                        self.assertIn("; upstream carries an OpenSSL linking exception", package["comment"])

    def test_generator_preserves_interpolated_dependency_url(self):
        self.run_cmake(r'''
set(DEVOUR_WINDOWS_WIREGUARDNT_CONFIGURED 1)
set(DEVOUR_WIREGUARDNT_SOURCE_REPOSITORY [==[public;"url\unbalanced[
next]==])
devour_generate_release_metadata(
    OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/escaped-dependency"
    SOURCE_DIRECTORY "''' + SOURCE.as_posix() + '''"
    PLATFORM windows ARCHITECTURE AMD64 VERSION 0.3.0
    QT_VERSION 6.11.0 SOURCE_DATE_EPOCH 1786233600 PRODUCTION_RUNTIME 1)
''')
        raw = (self.root / "escaped-dependency" / "Devour.spdx.json").read_text(encoding="utf-8")
        package = next(item for item in json.loads(raw)["packages"] if item["name"] == "WireGuardNT")
        self.assertEqual(package["downloadLocation"], 'public;"url\\unbalanced[\nnext')


if __name__ == "__main__":
    unittest.main(verbosity=2)
