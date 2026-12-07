"""Portable stdlib tests for the read-only extracted-package preflight."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SOURCE = Path(__file__).resolve().parents[2]
SCRIPT = SOURCE / "scripts" / "verify-production-handoff.py"
SPEC = importlib.util.spec_from_file_location("production_handoff", SCRIPT)
PREFLIGHT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREFLIGHT)

# Deliberately synthetic public bytes, with no associated signer or secret.
CURRENT = hashlib.sha256(b"handoff current public fixture").hexdigest()
NEXT = hashlib.sha256(b"handoff next public fixture").hexdigest()
# The preflight compares these origins as strings and makes no network calls.
ORIGINS = ["https://www.iana.org", "https://www.icann.org:8443"]
LEAF_PIN = hashlib.sha256(b"synthetic public leaf certificate fingerprint").hexdigest()
SPKI_PIN = hashlib.sha256(b"synthetic public SPKI fingerprint").hexdigest()
ADAPTER = "c82bb89d-4ea9-4e4f-9f3f-0b5da1b120ec"


class ProductionHandoffTests(unittest.TestCase):
    def setUp(self):
        if PureWindowsPath(tempfile.gettempdir()).drive.lower() == "w:":
            self.fail("Test temp directory must not be on W:")
        self.temporary = tempfile.TemporaryDirectory(prefix="devour-handoff-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "package"
        self.root.mkdir()
        self.agent_bytes = b"non-running agent fixture bytes\0" * 1024
        self.expected_origins = ORIGINS.copy()
        self.metadata = {
            "schema": "devour.client-public-configuration.v1",
            "applicationVersion": "0.3.0", "platform": "windows", "architecture": "AMD64",
            "verdict": "PUBLIC_CONFIGURATION_ONLY_NOT_SIGNED_OR_LIVE_ACCEPTED",
            "localAgentProtocol": 6, "CLIENT_LIFECYCLE": True, "PRODUCTION_RUNTIME": True,
            "apiOrigins": ORIGINS.copy(),
            "trustedSigningKeys": [{"id": "release-2026-current", "publicKeyHex": CURRENT}],
            "agentExpectedSha256": hashlib.sha256(self.agent_bytes).hexdigest(),
            "agentRelativePath": "bin/devour-vpn-agent.exe", "customCaSha256": "",
        }
        self.agent = self.root / self.metadata["agentRelativePath"]
        self.agent.parent.mkdir()
        self.agent.write_bytes(self.agent_bytes)
        self.agent.chmod(0o755)
        self.write_metadata()

    def write_metadata(self):
        (self.root / PREFLIGHT.METADATA_NAME).write_text(
            json.dumps(self.metadata), encoding="utf-8")

    def arguments(self):
        args = ["--package-root", str(self.root)]
        for origin in self.expected_origins:
            args.extend(["--expected-origin", origin])
        args.extend(["--expected-current-key-id", "release-2026-current",
                     "--expected-current-public-key-hex", CURRENT])
        return args

    def use_udp(self):
        self.expected_origins = ["https://8.8.8.8", "https://1.1.1.1:8443"]
        self.helper_bytes = b"non-running UDP helper fixture bytes\0" * 1024
        self.helper_sha = hashlib.sha256(self.helper_bytes).hexdigest()
        self.helper = self.root / PREFLIGHT.UDP_HELPER_PATH
        self.helper.parent.mkdir(parents=True)
        self.helper.write_bytes(self.helper_bytes)
        self.metadata.update({
            "schema": "devour.client-public-configuration.v2",
            "apiOrigins": self.expected_origins.copy(),
            "customCaSha256": hashlib.sha256(b"synthetic public CA fixture bytes").hexdigest(),
            "apiTransport": {"kind": "http3-udp", "helperRelativePath": PREFLIGHT.UDP_HELPER_PATH,
                             "helperSha256": self.helper_sha},
        })
        self.write_metadata()

    def udp_arguments(self):
        return self.arguments() + ["--expected-api-transport", "http3-udp",
                                   "--expected-udp-helper-sha256", self.helper_sha]

    def use_leaf(self):
        self.use_udp()
        self.metadata["schema"] = "devour.client-public-configuration.v3"
        self.metadata["customCaSha256"] = ""
        self.metadata["apiTransport"].update(tlsTrustMode="leaf-sha256", tlsLeafSha256=LEAF_PIN)
        self.metadata["windowsAgent"] = {
            "adapterGuid": ADAPTER, "expectedServiceSid": PREFLIGHT.WINDOWS_SERVICE_SID,
            "pipeName": PREFLIGHT.WINDOWS_PIPE_NAME,
        }
        self.write_metadata()

    def leaf_arguments(self):
        return self.udp_arguments() + ["--expected-tls-trust-mode", "leaf-sha256",
                                      "--expected-tls-leaf-sha256", LEAF_PIN,
                                      "--expected-adapter-guid", ADAPTER]

    def run_cli(self, args=None, success=False, error=None):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT)] +
                                (self.arguments() if args is None else args),
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.stderr, "")
        self.assertLess(len(result.stdout), 2048)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS" if success else "FAIL", report)
        self.assertEqual(result.returncode, 0 if success else 1, report)
        self.assertEqual(report["scope"], PREFLIGHT.SCOPE)
        self.assertFalse(report["binaryAttestation"])
        self.assertFalse(report["networkAccessed"])
        self.assertFalse(report["filesModified"])
        if error:
            self.assertEqual(report["errorCode"], error)
        return report

    def test_windows_current_only_cli_passes_and_is_read_only(self):
        paths_before = sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*"))
        contents_before = {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        report = self.run_cli(success=True)
        self.assertEqual(report["checks"]["signingKeyCount"], 1)
        self.assertEqual(report["checks"]["agentSha256"], self.metadata["agentExpectedSha256"])
        self.assertIn("Unsigned metadata", report["limitation"])
        self.assertEqual(paths_before, sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*")))
        self.assertEqual(contents_before, {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()})

    def test_linux_configured_subdirectory_is_supported(self):
        self.metadata["platform"] = "linux"
        self.metadata["architecture"] = "aarch64"
        self.metadata["agentRelativePath"] = "usr/libexec/devour-vpn-agent"
        agent = self.root / self.metadata["agentRelativePath"]
        agent.parent.mkdir(parents=True)
        agent.write_bytes(self.agent_bytes)
        agent.chmod(0o755)
        self.write_metadata()
        self.run_cli(success=True)

    def test_linux_split_metadata_and_agent_share_one_install_prefix(self):
        prefix = self.root / "usr"
        relative = "share/doc/devour/" + PREFLIGHT.METADATA_NAME
        metadata_path = prefix / relative
        self.metadata.update({
            "schema": "devour.client-public-configuration.v4", "applicationVersion": "0.6.1",
            "platform": "linux", "apiOrigins": [], "apiDiscovery": "access-key-v2",
            "agentRelativePath": "libexec/devour-vpn-agent", "windowsAgent": {},
            "apiTransport": {"kind": "https-tcp", "helperRelativePath": "", "helperSha256": "",
                             "tlsTrustMode": "spki-sha256", "tlsLeafSha256": "",
                             "tlsSpkiSha256": SPKI_PIN},
        })
        agent = prefix / self.metadata["agentRelativePath"]
        agent.parent.mkdir(parents=True)
        agent.write_bytes(self.agent_bytes)
        agent.chmod(0o755)
        metadata_path.parent.mkdir(parents=True)
        metadata_path.write_text(json.dumps(self.metadata), encoding="utf-8")
        self.expected_origins = []
        trust = self.arguments()[2:] + ["--expected-tls-trust-mode", "spki-sha256",
                                       "--expected-tls-spki-sha256", SPKI_PIN]
        args = ["--package-root", str(prefix)] + trust
        self.run_cli(args + ["--metadata-relative-path", relative], success=True)
        self.run_cli(args + ["--metadata-relative-path", "../" + relative], error="METADATA_PATH_INVALID")
        self.run_cli(["--package-root", str(metadata_path.parent)] + trust, error="PACKAGE_UNREADABLE")

    def test_overlap_requires_matching_explicit_next_pair(self):
        self.metadata["trustedSigningKeys"].append({"id": "release-2027-next", "publicKeyHex": NEXT})
        self.write_metadata()
        self.run_cli(error="EXPECTED_SIGNING_KEYS_MISMATCH")
        args = self.arguments() + ["--expected-next-key-id", "release-2027-next",
                                  "--expected-next-public-key-hex", NEXT.upper()]
        self.assertEqual(self.run_cli(args, success=True)["checks"]["signingKeyCount"], 2)

    def test_expected_next_pair_is_all_or_nothing(self):
        for flag, value in (("--expected-next-key-id", "release-2027-next"),
                            ("--expected-next-public-key-hex", NEXT)):
            with self.subTest(flag=flag):
                self.run_cli(self.arguments() + [flag, value], error="EXPECTED_NEXT_PAIR_INCOMPLETE")

    def test_no_hidden_expected_next_pin(self):
        self.run_cli(self.arguments() + ["--expected-next-key-id", "release-2027-next",
                                        "--expected-next-public-key-hex", NEXT],
                     error="EXPECTED_SIGNING_KEYS_MISMATCH")

    def test_ordered_origins_must_match_exactly(self):
        self.metadata["apiOrigins"].reverse()
        self.write_metadata()
        self.run_cli(error="EXPECTED_ORIGINS_MISMATCH")

    def test_current_public_bytes_and_id_must_match(self):
        for field, value in (("publicKeyHex", NEXT), ("id", "release-other")):
            with self.subTest(field=field):
                self.metadata["trustedSigningKeys"][0] = {"id": "release-2026-current", "publicKeyHex": CURRENT}
                self.metadata["trustedSigningKeys"][0][field] = value
                self.write_metadata()
                self.run_cli(error="EXPECTED_SIGNING_KEYS_MISMATCH")

    def test_duplicate_json_fields_are_rejected_at_any_depth(self):
        for original, duplicate in ((('"platform": "windows"'), ('"platform": "windows", "platform": "linux"')),
                                    (('"id": "release-2026-current"'), ('"id": "release-2026-current", "id": "other"'))):
            with self.subTest(original=original):
                document = json.dumps(self.metadata).replace(original, duplicate)
                (self.root / PREFLIGHT.METADATA_NAME).write_text(document, encoding="utf-8")
                self.run_cli(error="METADATA_DUPLICATE_FIELD")

    def test_unknown_or_missing_fields_are_rejected(self):
        original = copy.deepcopy(self.metadata)
        for mutate in (lambda value: value.update({"unexpected": "DO_NOT_ECHO_SENTINEL"}),
                       lambda value: value.pop("customCaSha256"),
                       lambda value: value["trustedSigningKeys"][0].update({"trustMe": True})):
            with self.subTest(mutate=mutate):
                self.metadata = copy.deepcopy(original)
                mutate(self.metadata)
                self.write_metadata()
                report = self.run_cli()
                self.assertNotIn("DO_NOT_ECHO_SENTINEL", json.dumps(report))

    def test_exact_scalar_types_and_supported_versions(self):
        original = copy.deepcopy(self.metadata)
        cases = [("applicationVersion", "0.2.0"), ("localAgentProtocol", 5),
                 ("localAgentProtocol", 6.0), ("localAgentProtocol", True),
                 ("CLIENT_LIFECYCLE", 1), ("PRODUCTION_RUNTIME", "true"),
                 ("PRODUCTION_RUNTIME", False), ("schema", "other"),
                 ("platform", "apple"), ("architecture", []),
                 ("verdict", "LIVE_ACCEPTED"), ("customCaSha256", None)]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.metadata = copy.deepcopy(original)
                self.metadata[field] = value
                self.write_metadata()
                self.run_cli()

    def test_invalid_json_and_non_json_numeric_constants(self):
        for raw in (b"{", b"[]", b"\xff", b"{\"platform\":NaN}", b"{\"platform\":Infinity}"):
            with self.subTest(raw=raw):
                (self.root / PREFLIGHT.METADATA_NAME).write_bytes(raw)
                self.run_cli()

    def test_metadata_size_limit_before_parse(self):
        (self.root / PREFLIGHT.METADATA_NAME).write_bytes(b" " * (PREFLIGHT.MAX_METADATA_BYTES + 1))
        self.run_cli(error="METADATA_TOO_LARGE")

    def test_origin_shape_and_placeholder_rejection(self):
        origins = ["http://api.devour.invalid", "https://api.devour.invalid/", "https://user:password@api.devour.invalid",
                   "https://api.devour.invalid?query", "https://api.devour.invalid#fragment", "https://api.devour.invalid:0",
                   "https://api.devour.invalid:65536", "https://api.devour.invalid:", "https://api.example.com",
                   "https://api.example.org", "https://api.example.net", "https://api.company.test",
                   "https://localhost", "https://api.localhost", "https://service.invalid", "https://api.local",
                   "https://test.devour.invalid", "https://127.0.0.1", "https://192.0.2.1", "https://192.168.1.1",
                   "https://198.51.100.4", "https://203.0.113.5", "https://100.64.0.1", "https://224.0.0.1",
                   "https://[::1]", "https://[2001:db8::1]", "https://api.devour.invalid\n", "https://127.1",
                   "https://[2606:4700:4700::1111]trailing", "https://127.0x0.1", "https://api.placeholder.com"]
        for origin in origins:
            with self.subTest(origin=origin):
                with self.assertRaises(PREFLIGHT.PreflightError):
                    PREFLIGHT.validate_origins([origin])

    def test_public_origins_accept_hostname_ipv4_and_ipv6_without_network(self):
        for origin in (ORIGINS[0], "https://www.iana.org:443", "https://8.8.8.8", "https://[2606:4700:4700::1111]"):
            self.assertEqual(PREFLIGHT.validate_origins([origin]), [origin])

    def test_origin_count_types_and_duplicates(self):
        for origins in ([], [ORIGINS[0]] * 2, [ORIGINS[0]] * 5, [1], ORIGINS[0]):
            with self.subTest(origins=origins):
                self.metadata["apiOrigins"] = origins
                self.write_metadata()
                self.run_cli()

    def test_fixture_key_ids_rejected_even_with_explicit_expectation(self):
        for key_id in ("verification-key", "contract-probe", "manifest-test-2026", "catalog-2026-07", "demo-key"):
            with self.subTest(key_id=key_id):
                args = self.arguments()
                args[args.index("--expected-current-key-id") + 1] = key_id
                self.run_cli(args, error="SIGNING_KEY_ID_PLACEHOLDER")

    def test_repeated_byte_and_rfc_public_keys_rejected(self):
        for key in sorted(PREFLIGHT.FIXTURE_KEYS) + ["00" * 32, "ab" * 32, "ff" * 32]:
            with self.subTest(key=key):
                with self.assertRaisesRegex(PREFLIGHT.PreflightError, "SIGNING_KEY_PLACEHOLDER"):
                    PREFLIGHT.validate_pin("release-current", key.upper())

    def test_bad_key_shapes_and_duplicate_ring_rejected(self):
        for key_id, key in (("Upper", CURRENT), ("a" * 65, CURRENT), ("release", "g" * 64),
                            ("release", CURRENT + "\n"), ("release", CURRENT[:-1])):
            with self.assertRaises(PREFLIGHT.PreflightError):
                PREFLIGHT.validate_pin(key_id, key)
        for key in ({"id": "release-2026-current", "publicKeyHex": NEXT},
                    {"id": "release-2027-next", "publicKeyHex": CURRENT.upper()}):
            self.metadata["trustedSigningKeys"] = [{"id": "release-2026-current", "publicKeyHex": CURRENT}, key]
            self.write_metadata()
            self.run_cli(error="SIGNING_RING_DUPLICATE")

    def test_wrong_agent_pin_and_malformed_hash(self):
        self.agent.write_bytes(self.agent_bytes + b"changed")
        self.run_cli(error="AGENT_SHA256_MISMATCH")
        self.metadata["agentExpectedSha256"] = "0" * 63
        self.write_metadata()
        self.run_cli(error="AGENT_PIN_INVALID")

    def test_agent_relative_path_rejects_escape_drive_and_sensitive_names(self):
        for path in ("../devour-vpn-agent.exe", "/bin/devour-vpn-agent.exe", "C:/bin/devour-vpn-agent.exe",
                     "W:/bin/devour-vpn-agent.exe", "bin\\devour-vpn-agent.exe", "bin//devour-vpn-agent.exe",
                     "bin/./devour-vpn-agent.exe", "bin/../devour-vpn-agent.exe", "secrets/devour-vpn-agent.exe",
                     ".env/devour-vpn-agent.exe", "bundle.pem/devour-vpn-agent.exe", "bin./devour-vpn-agent.exe",
                     "NUL/devour-vpn-agent.exe", "bin/not-an-agent.exe"):
            with self.subTest(path=path):
                self.metadata["agentRelativePath"] = path
                self.write_metadata()
                self.run_cli()

    def test_w_drive_root_is_rejected_before_io(self):
        args = self.arguments()
        args[1] = "W:\\package"
        self.run_cli(args, error="FORBIDDEN_DRIVE")

    def test_device_and_unc_roots_are_rejected_before_io(self):
        for root in ("\\\\?\\W:\\package", "\\\\?\\C:\\package", "\\\\server\\package", "//server/package"):
            with self.subTest(root=root):
                args = self.arguments()
                args[1] = root
                self.run_cli(args, error="PACKAGE_ROOT_INVALID")

    def test_missing_metadata_or_agent_and_directory_are_rejected(self):
        path = self.root / PREFLIGHT.METADATA_NAME
        path.unlink()
        self.run_cli(error="PACKAGE_UNREADABLE")
        self.write_metadata()
        self.agent.unlink()
        self.run_cli(error="PACKAGE_UNREADABLE")
        self.agent.mkdir()
        self.run_cli(error="FILE_NOT_REGULAR")

    def test_empty_agent_rejected(self):
        self.agent.write_bytes(b"")
        self.metadata["agentExpectedSha256"] = hashlib.sha256(b"").hexdigest()
        self.write_metadata()
        self.run_cli(error="AGENT_FILE_EMPTY")

    @unittest.skipIf(os.name == "nt", "Windows extraction does not preserve POSIX executable mode")
    def test_linux_agent_requires_executable_mode_on_posix(self):
        self.metadata["platform"] = "linux"
        self.metadata["agentRelativePath"] = "bin/devour-vpn-agent"
        self.agent.rename(self.root / self.metadata["agentRelativePath"])
        (self.root / self.metadata["agentRelativePath"]).chmod(0o644)
        self.write_metadata()
        self.run_cli(error="AGENT_NOT_EXECUTABLE")

    def make_symlink(self, target, link, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (NotImplementedError, OSError) as error:
            self.skipTest("Host does not allow temporary symlinks: " + type(error).__name__)

    def test_agent_symlink_is_rejected(self):
        actual = Path(self.temporary.name) / "outside-agent"
        actual.write_bytes(self.agent_bytes)
        self.agent.unlink()
        self.make_symlink(actual, self.agent)
        self.run_cli(error="PATH_LINK_REJECTED")

    def test_directory_symlink_traversal_is_rejected(self):
        actual = Path(self.temporary.name) / "outside-directory"
        actual.mkdir()
        (actual / "devour-vpn-agent.exe").write_bytes(self.agent_bytes)
        self.make_symlink(actual, self.root / "shortcut", directory=True)
        self.metadata["agentRelativePath"] = "shortcut/devour-vpn-agent.exe"
        self.write_metadata()
        self.run_cli(error="PATH_LINK_REJECTED")

    def test_metadata_symlink_is_rejected(self):
        actual = Path(self.temporary.name) / "outside-metadata.json"
        actual.write_text(json.dumps(self.metadata), encoding="utf-8")
        metadata = self.root / PREFLIGHT.METADATA_NAME
        metadata.unlink()
        self.make_symlink(actual, metadata)
        self.run_cli(error="PATH_LINK_REJECTED")

    def test_windows_reparse_attributes_are_rejected(self):
        fake = mock.Mock(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        self.assertTrue(PREFLIGHT._linked(fake))

    def test_windows_path_and_descriptor_creation_time_are_comparable(self):
        fields = dict(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_birthtime_ns=5)
        path_info = mock.Mock(**fields, st_ctime_ns=5)
        descriptor_info = mock.Mock(**fields, st_ctime_ns=6)
        with mock.patch.object(PREFLIGHT.os, "name", "nt"):
            self.assertEqual(PREFLIGHT._file_identity(path_info), PREFLIGHT._file_identity(descriptor_info))
            descriptor_info.st_birthtime_ns = 7
            self.assertNotEqual(PREFLIGHT._file_identity(path_info), PREFLIGHT._file_identity(descriptor_info))

    def test_descriptor_change_time_is_still_checked_after_read(self):
        real_fstat = PREFLIGHT.os.fstat
        calls = 0
        def changed_fstat(descriptor):
            nonlocal calls
            info = real_fstat(descriptor)
            calls += 1
            if calls == 2:
                return mock.Mock(st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size,
                                 st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns + 1,
                                 st_birthtime_ns=getattr(info, "st_birthtime_ns", info.st_ctime_ns))
            return info
        with mock.patch.object(PREFLIGHT.os, "fstat", side_effect=changed_fstat):
            with self.assertRaisesRegex(PREFLIGHT.PreflightError, "PACKAGE_CHANGED_DURING_CHECK"):
                with PREFLIGHT.regular_file(self.root, self.metadata["agentRelativePath"]):
                    pass

    def test_cli_errors_are_json_without_echoing_arguments(self):
        for args in ([], self.arguments() + ["--unknown", "DO_NOT_ECHO_SENTINEL"],
                     self.arguments() + ["--expected-next-key-id"]):
            with self.subTest(args=args):
                report = self.run_cli(args, error="CLI_ARGUMENTS_INVALID")
                self.assertNotIn("DO_NOT_ECHO_SENTINEL", json.dumps(report))

    def test_file_mutation_during_read_is_rejected(self):
        with self.assertRaisesRegex(PREFLIGHT.PreflightError, "PACKAGE_CHANGED_DURING_CHECK"):
            with PREFLIGHT.regular_file(self.root, self.metadata["agentRelativePath"]) as stream:
                stream.read(1)
                with self.agent.open("ab") as output:
                    output.write(b"mutation")

    def test_schema2_tcp_passes_with_empty_helper_fields(self):
        self.metadata["schema"] = "devour.client-public-configuration.v2"
        self.metadata["apiTransport"] = {"kind": "https-tcp", "helperRelativePath": "", "helperSha256": ""}
        self.write_metadata()
        for args in (self.arguments(), self.arguments() + ["--expected-api-transport", "https-tcp"]):
            report = self.run_cli(args, success=True)
            self.assertEqual(report["checks"]["apiTransport"], "https-tcp")
            self.assertEqual(report["checks"]["udpHelperSha256"], "")

    def test_udp_helper_bytes_and_independent_pin_match_without_network_or_writes(self):
        self.use_udp()
        contents = {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        report = self.run_cli(self.udp_arguments(), success=True)
        self.assertEqual(report["checks"]["apiTransport"], "http3-udp")
        self.assertEqual(report["checks"]["udpHelperSha256"], self.helper_sha)
        self.assertEqual(contents, {str(path): path.read_bytes()
                                   for path in self.root.rglob("*") if path.is_file()})

    def test_udp_requires_explicit_transport_and_independent_helper_pin(self):
        self.use_udp()
        self.run_cli(error="EXPECTED_API_TRANSPORT_MISMATCH")
        self.run_cli(self.arguments() + ["--expected-udp-helper-sha256", self.helper_sha],
                     error="EXPECTED_UDP_HELPER_PIN_UNEXPECTED")
        self.run_cli(self.arguments() + ["--expected-api-transport", "http3-udp"],
                     error="EXPECTED_UDP_HELPER_PIN_REQUIRED")
        for malformed in ("", "f" * 63, "z" * 64, "ab" * 32 + "\n"):
            args = self.udp_arguments()
            args[-1] = malformed
            self.run_cli(args, error="EXPECTED_UDP_HELPER_PIN_REQUIRED")
        args = self.udp_arguments()
        args[-1] = self.helper_sha.upper()
        self.run_cli(args, success=True)

    def test_tcp_or_legacy_metadata_cannot_downgrade_expected_udp(self):
        self.use_udp()
        self.metadata["apiTransport"] = {"kind": "https-tcp", "helperRelativePath": "", "helperSha256": ""}
        self.write_metadata()
        self.run_cli(self.udp_arguments(), error="EXPECTED_API_TRANSPORT_MISMATCH")
        self.metadata["schema"] = "devour.client-public-configuration.v1"
        self.metadata.pop("apiTransport")
        self.write_metadata()
        self.run_cli(self.udp_arguments(), error="EXPECTED_API_TRANSPORT_MISMATCH")
        self.run_cli(self.arguments() + ["--expected-api-transport", "https-tcp"], success=True)

    def test_udp_helper_pin_and_actual_bytes_are_independently_checked(self):
        self.use_udp()
        args = self.udp_arguments()
        args[-1] = "a" * 64
        self.run_cli(args, error="EXPECTED_UDP_HELPER_PIN_MISMATCH")
        self.helper.write_bytes(self.helper_bytes + b"changed")
        self.run_cli(self.udp_arguments(), error="UDP_HELPER_SHA256_MISMATCH")
        # Rewriting both helper and unsigned metadata still cannot change the
        # independent expected bytes supplied by the trusted release caller.
        self.metadata["apiTransport"]["helperSha256"] = hashlib.sha256(self.helper.read_bytes()).hexdigest()
        self.write_metadata()
        self.run_cli(self.udp_arguments(), error="EXPECTED_UDP_HELPER_PIN_MISMATCH")

    def test_udp_transport_fields_have_exact_shape_and_types(self):
        self.use_udp()
        original = copy.deepcopy(self.metadata)
        cases = [(None, "API_TRANSPORT_SHAPE_INVALID"), ([], "API_TRANSPORT_SHAPE_INVALID"),
                 ({}, "API_TRANSPORT_SHAPE_INVALID")]
        valid = original["apiTransport"]
        for field in valid:
            missing = valid.copy()
            missing.pop(field)
            cases.append((missing, "API_TRANSPORT_SHAPE_INVALID"))
        cases.append(({**valid, "unexpected": "DO_NOT_ECHO_SENTINEL"}, "API_TRANSPORT_SHAPE_INVALID"))
        for value in (None, True, 7, "auto", "HTTP3-UDP", "https-udp"):
            cases.append(({**valid, "kind": value}, "API_TRANSPORT_INVALID"))
        for value in (None, True, [], "", "z" * 64, "f" * 63, self.helper_sha.upper()):
            cases.append(({**valid, "helperSha256": value}, "UDP_HELPER_PIN_INVALID"))
        for transport, error in cases:
            with self.subTest(transport=transport):
                self.metadata = copy.deepcopy(original)
                self.metadata["apiTransport"] = transport
                self.write_metadata()
                report = self.run_cli(self.udp_arguments(), error=error)
                self.assertNotIn("DO_NOT_ECHO_SENTINEL", json.dumps(report))
        self.metadata = copy.deepcopy(original)
        document = json.dumps(self.metadata).replace('"kind": "http3-udp"',
            '"kind": "http3-udp", "kind": "https-tcp"')
        (self.root / PREFLIGHT.METADATA_NAME).write_text(document, encoding="utf-8")
        self.run_cli(self.udp_arguments(), error="METADATA_DUPLICATE_FIELD")

    def test_tcp_cannot_smuggle_helper_configuration(self):
        self.metadata["schema"] = "devour.client-public-configuration.v2"
        for field, value in (("helperRelativePath", PREFLIGHT.UDP_HELPER_PATH),
                             ("helperSha256", "f" * 64), ("helperRelativePath", None),
                             ("helperSha256", False)):
            self.metadata["apiTransport"] = {"kind": "https-tcp", "helperRelativePath": "", "helperSha256": ""}
            self.metadata["apiTransport"][field] = value
            self.write_metadata()
            self.run_cli(error="TCP_HELPER_CONFIGURATION_INVALID")

    def test_udp_requires_windows_ca_and_global_ipv4_not_dns(self):
        self.use_udp()
        original = copy.deepcopy(self.metadata)
        cases = [("platform", "linux", "UDP_PLATFORM_UNSUPPORTED"),
                 ("customCaSha256", "", "UDP_CA_PIN_REQUIRED"),
                 ("apiOrigins", [ORIGINS[0]], "UDP_ORIGIN_REQUIRES_GLOBAL_IPV4"),
                 ("apiOrigins", ["https://[2606:4700:4700::1111]"], "UDP_ORIGIN_REQUIRES_GLOBAL_IPV4"),
                 ("apiOrigins", ["https://10.0.0.1"], "ORIGIN_PLACEHOLDER"),
                 ("apiOrigins", ["https://192.0.2.1"], "ORIGIN_PLACEHOLDER"),
                 ("apiOrigins", ["https://8.08.8.8"], "UDP_ORIGIN_REQUIRES_GLOBAL_IPV4")]
        for field, value, error in cases:
            with self.subTest(field=field, value=value):
                self.metadata = copy.deepcopy(original)
                self.metadata[field] = value
                self.write_metadata()
                self.run_cli(self.udp_arguments(), error=error)
        self.metadata = original
        self.write_metadata()
        args = self.udp_arguments()
        args[args.index("--expected-origin") + 1] = ORIGINS[0]
        self.run_cli(args, error="UDP_ORIGIN_REQUIRES_GLOBAL_IPV4")

    def test_udp_helper_path_is_exact_before_any_helper_io(self):
        self.use_udp()
        for relative in ("engines/client-api-udp/devour-client-api-udp.exe",
                         "bin/engines/other/devour-client-api-udp.exe",
                         "bin/engines/client-api-udp/other.exe",
                         "../devour-client-api-udp.exe", "W:/devour-client-api-udp.exe",
                         "secrets/devour-client-api-udp.exe", "bundle.pem/devour-client-api-udp.exe",
                         "bin/engines/client-api-udp/../devour-client-api-udp.exe",
                         "/bin/engines/client-api-udp/devour-client-api-udp.exe",
                         PREFLIGHT.UDP_HELPER_PATH.replace("/", "\\"), None, [], 1):
            with self.subTest(relative=relative):
                self.metadata["apiTransport"]["helperRelativePath"] = relative
                self.write_metadata()
                self.run_cli(self.udp_arguments(), error="UDP_HELPER_PATH_INVALID")

    def test_udp_missing_empty_or_nonregular_helper_is_rejected(self):
        self.use_udp()
        self.helper.unlink()
        self.run_cli(self.udp_arguments(), error="PACKAGE_UNREADABLE")
        self.helper.mkdir()
        self.run_cli(self.udp_arguments(), error="FILE_NOT_REGULAR")
        self.helper.rmdir()
        self.helper.write_bytes(b"")
        self.run_cli(self.udp_arguments(), error="UDP_HELPER_FILE_EMPTY")

    def test_udp_helper_symlink_is_rejected(self):
        self.use_udp()
        actual = Path(self.temporary.name) / "outside-helper"
        actual.write_bytes(self.helper_bytes)
        self.helper.unlink()
        self.make_symlink(actual, self.helper)
        self.run_cli(self.udp_arguments(), error="PATH_LINK_REJECTED")

    def test_udp_helper_directory_symlink_is_rejected(self):
        self.use_udp()
        actual = Path(self.temporary.name) / "outside-helper-directory"
        actual.mkdir()
        (actual / self.helper.name).write_bytes(self.helper_bytes)
        self.helper.unlink()
        self.helper.parent.rmdir()
        self.make_symlink(actual, self.helper.parent, directory=True)
        self.run_cli(self.udp_arguments(), error="PATH_LINK_REJECTED")

    def test_udp_helper_mutation_during_read_is_rejected(self):
        self.use_udp()
        with self.assertRaisesRegex(PREFLIGHT.PreflightError, "PACKAGE_CHANGED_DURING_CHECK"):
            with PREFLIGHT.regular_file(self.root, PREFLIGHT.UDP_HELPER_PATH) as stream:
                stream.read(1)
                with self.helper.open("ab") as output:
                    output.write(b"mutation")

    def test_unknown_expected_transport_is_rejected_without_echo(self):
        report = self.run_cli(self.arguments() + ["--expected-api-transport", "DO_NOT_ECHO_SENTINEL"],
                              error="EXPECTED_API_TRANSPORT_INVALID")
        self.assertNotIn("DO_NOT_ECHO_SENTINEL", json.dumps(report))

    def test_schema3_leaf_pin_requires_independent_expectation_without_ca(self):
        self.use_leaf()
        report = self.run_cli(self.leaf_arguments(), success=True)
        self.assertEqual(report["checks"]["tlsTrustMode"], "leaf-sha256")
        self.assertEqual(report["checks"]["tlsLeafSha256"], LEAF_PIN)
        self.run_cli(self.udp_arguments(), error="EXPECTED_TLS_TRUST_MODE_MISMATCH")
        args = self.leaf_arguments()
        args[args.index("--expected-tls-leaf-sha256") + 1] = NEXT
        self.run_cli(args, error="EXPECTED_TLS_LEAF_PIN_MISMATCH")
        self.metadata["apiTransport"]["tlsLeafSha256"] = NEXT
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="EXPECTED_TLS_LEAF_PIN_MISMATCH")

    def test_leaf_pin_shape_placeholder_and_mixed_trust_rejected(self):
        self.use_leaf()
        original = copy.deepcopy(self.metadata)
        cases = [(None, "TLS_LEAF_PIN_INVALID"), (False, "TLS_LEAF_PIN_INVALID"),
                 ([], "TLS_LEAF_PIN_INVALID"), ("", "TLS_LEAF_PIN_INVALID"),
                 (LEAF_PIN.upper(), "TLS_LEAF_PIN_INVALID"), (LEAF_PIN[:-1], "TLS_LEAF_PIN_INVALID"),
                 (LEAF_PIN + "\n", "TLS_LEAF_PIN_INVALID"), ("g" * 64, "TLS_LEAF_PIN_INVALID"),
                 ("ab" * 32, "TLS_LEAF_PIN_PLACEHOLDER"),
                 (hashlib.sha256(b"").hexdigest(), "TLS_LEAF_PIN_PLACEHOLDER")]
        for pin, error in cases:
            with self.subTest(pin=pin):
                self.metadata = copy.deepcopy(original)
                self.metadata["apiTransport"]["tlsLeafSha256"] = pin
                self.write_metadata()
                self.run_cli(self.leaf_arguments(), error=error)
        self.metadata = original
        self.metadata["customCaSha256"] = CURRENT
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="TLS_MIXED_TRUST_REJECTED")

    def test_leaf_trust_cannot_be_downgraded_to_ca_or_tcp(self):
        self.use_leaf()
        self.metadata["apiTransport"]["tlsTrustMode"] = "ca"
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="CA_LEAF_PIN_UNEXPECTED")
        self.metadata["apiTransport"]["tlsLeafSha256"] = ""
        self.metadata["customCaSha256"] = CURRENT
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="EXPECTED_TLS_TRUST_MODE_MISMATCH")
        self.metadata["apiTransport"].update(kind="https-tcp", helperRelativePath="", helperSha256="",
                                              tlsTrustMode="leaf-sha256", tlsLeafSha256=LEAF_PIN)
        self.write_metadata()
        self.run_cli(self.arguments(), error="TLS_LEAF_REQUIRES_UDP")

    def test_leaf_expected_inputs_are_strict_and_do_not_echo(self):
        self.use_leaf()
        for pin in ("", LEAF_PIN.upper(), "ab" * 32):
            args = self.leaf_arguments()
            args[args.index("--expected-tls-leaf-sha256") + 1] = pin
            self.run_cli(args)
        self.run_cli(self.udp_arguments() + ["--expected-tls-leaf-sha256", LEAF_PIN],
                     error="EXPECTED_TLS_LEAF_PIN_UNEXPECTED")
        report = self.run_cli(self.udp_arguments() + ["--expected-tls-trust-mode", "DO_NOT_ECHO_SENTINEL"],
                              error="EXPECTED_TLS_TRUST_MODE_INVALID")
        self.assertNotIn("DO_NOT_ECHO_SENTINEL", json.dumps(report))

    def test_schema3_exact_trust_and_windows_identity_shapes(self):
        self.use_leaf()
        original = copy.deepcopy(self.metadata)
        for field in ("tlsTrustMode", "tlsLeafSha256"):
            self.metadata = copy.deepcopy(original)
            self.metadata["apiTransport"].pop(field)
            self.write_metadata()
            self.run_cli(self.leaf_arguments(), error="API_TRANSPORT_SHAPE_INVALID")
        for value in (None, False, "automatic", "LEAF-SHA256"):
            self.metadata = copy.deepcopy(original)
            self.metadata["apiTransport"]["tlsTrustMode"] = value
            self.write_metadata()
            self.run_cli(self.leaf_arguments(), error="TLS_TRUST_MODE_INVALID")
        for value in (None, [], {}, {**original["windowsAgent"], "extra": True}):
            self.metadata = copy.deepcopy(original)
            self.metadata["windowsAgent"] = value
            self.write_metadata()
            self.run_cli(self.leaf_arguments(), error="WINDOWS_AGENT_SHAPE_INVALID")

    def test_schema3_windows_identity_is_independently_bound(self):
        self.use_leaf()
        self.run_cli(self.leaf_arguments()[:-2], error="EXPECTED_ADAPTER_GUID_REQUIRED")
        args = self.leaf_arguments()
        args[-1] = "6c1c03c9-8608-402c-b2a9-243d227b81f0"
        self.run_cli(args, error="EXPECTED_ADAPTER_GUID_MISMATCH")
        self.run_cli(self.leaf_arguments() + ["--expected-service-sid", "S-1-5-32-544"],
                     error="EXPECTED_WINDOWS_AGENT_IDENTITY_INVALID")
        for value in sorted(PREFLIGHT.FIXTURE_GUIDS):
            self.metadata["windowsAgent"]["adapterGuid"] = value
            self.write_metadata()
            self.run_cli(self.leaf_arguments(), error="ADAPTER_GUID_PLACEHOLDER")
        self.metadata["windowsAgent"]["adapterGuid"] = ADAPTER
        self.metadata["windowsAgent"]["pipeName"] = r"\\.\pipe\OtherAgent"
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="WINDOWS_AGENT_IDENTITY_INVALID")

    def use_key_discovery(self):
        self.use_leaf()
        self.metadata.update(schema="devour.client-public-configuration.v4",
                             applicationVersion="0.6.1", apiOrigins=[], apiDiscovery="access-key-v2")
        self.expected_origins = []
        self.write_metadata()

    def test_schema4_uses_key_discovery_without_compiled_server_addresses(self):
        self.use_key_discovery()
        report = self.run_cli(self.leaf_arguments(), success=True)
        self.assertEqual(report["checks"]["originCount"], 0)
        self.assertEqual(report["checks"]["apiDiscovery"], "access-key-v2")
        self.assertEqual(report["checks"]["applicationVersion"], "0.6.1")

    def test_schema4_rejects_noncanonical_release_versions(self):
        self.use_key_discovery()
        for version in ("0.06.1", "0.6.01", "0.6", "0.6.1.0", "0.6.1-rc.1",
                        "0.6.1\n", "4294967296.6.1", 6):
            with self.subTest(version=version):
                self.metadata["applicationVersion"] = version
                self.write_metadata()
                self.run_cli(self.leaf_arguments(), error="APPLICATION_VERSION_UNSUPPORTED")

    def test_schema4_leaf_and_optional_spki_each_require_exact_expectation(self):
        self.use_key_discovery()
        self.metadata["apiTransport"]["tlsSpkiSha256"] = SPKI_PIN
        self.write_metadata()
        args = self.leaf_arguments() + ["--expected-tls-spki-sha256"]
        report = self.run_cli(args + [SPKI_PIN], success=True)
        self.assertEqual(report["checks"]["tlsLeafSha256"], LEAF_PIN)
        self.assertEqual(report["checks"]["tlsSpkiSha256"], SPKI_PIN)
        self.run_cli(self.leaf_arguments(), error="EXPECTED_TLS_SPKI_PIN_REQUIRED")
        self.run_cli(args + [NEXT], error="EXPECTED_TLS_SPKI_PIN_MISMATCH")
        self.run_cli(args + [SPKI_PIN.upper()], error="TLS_SPKI_PIN_INVALID")
        for pin, error in (("", "TLS_SPKI_PIN_INVALID"), (None, "TLS_SPKI_PIN_INVALID"),
                           (SPKI_PIN.upper(), "TLS_SPKI_PIN_INVALID"),
                           ("ab" * 32, "TLS_SPKI_PIN_PLACEHOLDER")):
            with self.subTest(pin=pin):
                self.metadata["apiTransport"]["tlsSpkiSha256"] = pin
                self.write_metadata()
                self.run_cli(args + [SPKI_PIN], error=error)
        self.metadata["apiTransport"].pop("tlsSpkiSha256")
        self.write_metadata()
        self.run_cli(args + [SPKI_PIN], error="EXPECTED_TLS_SPKI_PIN_MISMATCH")

    def test_schema4_tcp_spki_requires_pin_and_rejects_mixed_trust(self):
        self.use_key_discovery()
        self.metadata["apiTransport"] = {
            "kind": "https-tcp", "helperRelativePath": "", "helperSha256": "",
            "tlsTrustMode": "spki-sha256", "tlsLeafSha256": "", "tlsSpkiSha256": SPKI_PIN,
        }
        self.write_metadata()
        args = self.arguments() + ["--expected-tls-trust-mode", "spki-sha256",
                                   "--expected-adapter-guid", ADAPTER]
        self.run_cli(args, error="EXPECTED_TLS_SPKI_PIN_REQUIRED")
        pinned = args + ["--expected-tls-spki-sha256", SPKI_PIN]
        self.run_cli(pinned, success=True)
        self.run_cli(args + ["--expected-tls-spki-sha256", NEXT], error="EXPECTED_TLS_SPKI_PIN_MISMATCH")
        self.run_cli(pinned + ["--expected-tls-leaf-sha256", LEAF_PIN],
                     error="EXPECTED_TLS_LEAF_PIN_UNEXPECTED")
        self.run_cli(pinned + ["--expected-api-transport", "http3-udp"], error="TLS_SPKI_REQUIRES_TCP")
        for field in ("tlsLeafSha256", "customCaSha256"):
            baseline = copy.deepcopy(self.metadata)
            target = self.metadata["apiTransport"] if field == "tlsLeafSha256" else self.metadata
            target[field] = LEAF_PIN
            self.write_metadata()
            self.run_cli(pinned, error="TLS_MIXED_TRUST_REJECTED")
            self.metadata = baseline
        self.metadata["apiTransport"].pop("tlsSpkiSha256")
        self.write_metadata()
        self.run_cli(pinned, error="TLS_SPKI_PIN_REQUIRED")

    def test_schema4_refuses_any_compiled_or_expected_bootstrap_address(self):
        self.use_key_discovery()
        self.run_cli(self.leaf_arguments() + ["--expected-origin", "https://8.8.8.8"],
                     error="COMPILED_API_ORIGINS_FORBIDDEN")
        for origins in (["https://8.8.8.8"], "", None, {}):
            with self.subTest(origins=origins):
                self.metadata["apiOrigins"] = origins
                self.write_metadata()
                self.run_cli(self.leaf_arguments(), error="COMPILED_API_ORIGINS_FORBIDDEN")

    def test_schema4_requires_explicit_key_discovery_and_pinned_tls(self):
        self.use_key_discovery()
        self.metadata["apiDiscovery"] = "dns"
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="API_DISCOVERY_INVALID")
        self.metadata["apiDiscovery"] = "access-key-v2"
        self.metadata["apiTransport"]["tlsLeafSha256"] = ""
        self.write_metadata()
        self.run_cli(self.leaf_arguments(), error="TLS_LEAF_PIN_INVALID")

    def test_schema3_ca_mode_and_legacy_ca_support_remain(self):
        self.use_leaf()
        self.metadata["apiTransport"].update(tlsTrustMode="ca", tlsLeafSha256="")
        self.metadata["customCaSha256"] = CURRENT
        self.write_metadata()
        self.run_cli(self.udp_arguments() + ["--expected-adapter-guid", ADAPTER], success=True)
        self.metadata["schema"] = "devour.client-public-configuration.v2"
        self.metadata.pop("windowsAgent")
        self.metadata["apiTransport"].pop("tlsTrustMode")
        self.metadata["apiTransport"].pop("tlsLeafSha256")
        self.write_metadata()
        self.run_cli(self.udp_arguments(), success=True)
        self.run_cli(self.leaf_arguments(), error="EXPECTED_TLS_TRUST_MODE_MISMATCH")


if __name__ == "__main__":
    unittest.main()
