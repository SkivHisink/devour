"""Offline installer tests. No subprocess, real sockets, SSH or server writes."""

import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import unittest
from unittest import mock
import urllib.parse
import zipfile


RESOURCE = Path(__file__).resolve().parents[2] / "resources" / "self-hosted" / "install-xray.py"
SPEC = importlib.util.spec_from_file_location("self_hosted_install_resource", RESOURCE)
INSTALLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER)


def plan(tls=False):
    value = {"schema": 1, "ipv4": "192.0.2.10", "sshPort": 22, "domain": "",
             "selections": [{"protocol": 3, "port": 443}, {"protocol": 4, "port": 8388}]}
    if tls:
        value["domain"] = "vpn.example"
        value["selections"] += [{"protocol": 1, "port": 8443}, {"protocol": 2, "port": 9443}]
    return value


def encoded(value):
    return base64.b64encode(json.dumps(value).encode("utf-8")).decode("ascii")


def archive(content=b"\x7fELFsynthetic-xray-test-binary", duplicate=False, symlink=False):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as bundle:
        member = zipfile.ZipInfo("xray")
        if symlink:
            member.external_attr = (stat.S_IFLNK | 0o777) << 16
        bundle.writestr(member, content)
        if duplicate:
            with mock.patch("warnings.warn"):
                bundle.writestr("xray", content)
        # These are deliberately ignored: extractall() must never be used.
        bundle.writestr("../../etc/shadow", b"synthetic-untrusted-member")
    return output.getvalue()


class FakeHost:
    def __init__(self):
        self.supported_platform = True
        self.root = True
        self.arch = "x86_64"
        self.paths = set()
        self.busy = set()
        self.writes = {}
        self.modes = {}
        self.commands = []
        self.downloads = []
        self.directories = {}
        self.healthy_result = True
        self.health_checks = 0
        self.fail_command = None
        self.payload = archive()
        self.random_counter = 0

    def supported(self):
        return self.supported_platform

    def administrative(self):
        return self.root

    def architecture(self):
        return self.arch

    def exists(self, path):
        return path in self.paths

    def port_free(self, port, udp=False):
        return (port, udp) not in self.busy

    def run(self, args, timeout=30, capture=False):
        self.commands.append((args, timeout, capture))
        if self.fail_command and self.fail_command(args):
            raise INSTALLER.InstallFailure("timeout")
        if args == [INSTALLER.BINARY, "x25519"]:
            private = INSTALLER.encoded_url(bytes(range(32)))
            public = INSTALLER.encoded_url(bytes(range(32, 64)))
            return "PrivateKey: " + private + "\nPassword (PublicKey): " + public + "\nHash32: ignored\n"
        return ""

    def download(self, url):
        self.downloads.append(url)
        return self.payload

    def mkdir(self, path, mode=0o700):
        if path in self.paths:
            raise FileExistsError("synthetic-only")
        self.paths.add(path)
        self.directories[path] = mode

    def write(self, path, value, mode=0o600):
        if path in self.paths:
            raise FileExistsError("synthetic-only")
        self.paths.add(path)
        self.writes[path] = value
        self.modes[path] = mode

    def remove(self, path):
        self.paths.remove(path)
        del self.writes[path]

    def random(self, size):
        self.random_counter += 1
        return bytes([self.random_counter]) * size

    def healthy(self, selections):
        self.health_checks += 1
        return self.healthy_result

    def pause(self):
        pass


def write_fixture(destination):
    # This is a synthetic cross-language test artifact, never an installer run.
    # Resolve before writing so ../ and junction escapes cannot broaden scope.
    root = (RESOURCE.parents[2] / "roadmap-work" / "items" / "p2-pool-3-installer").resolve()
    target = Path(destination).resolve()
    if root not in target.parents or target.suffix != ".json":
        raise ValueError("fixture destination must be a JSON file inside the current item folder")
    _, keys = INSTALLER.render_configuration(plan(True), FakeHost())
    payload = {"schema": 1, "completed": True, "keys": keys}
    # Refuse to overwrite any existing user artifact.
    with target.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(INSTALLER.compact_json(payload) + "\n")


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.host = FakeHost()
        self.bundle = mock.patch.dict(INSTALLER.BUNDLES, {
            "x86_64": ("Xray-linux-64.zip", hashlib.sha256(self.host.payload).hexdigest())})
        self.bundle.start()
        self.addCleanup(self.bundle.stop)

    def invoke(self, mode, value=None, host=None):
        output = io.StringIO()
        INSTALLER.main([mode, encoded(plan() if value is None else value)],
                       self.host if host is None else host, output)
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertLessEqual(len(output.getvalue().encode("utf-8")), INSTALLER.MAX_REPLY)
        return json.loads(output.getvalue())

    def test_resource_import_has_no_system_effects(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("no process")), \
                mock.patch("socket.socket", side_effect=AssertionError("no socket")), \
                mock.patch("urllib.request.urlopen", side_effect=AssertionError("no download")):
            SPEC.loader.exec_module(INSTALLER)

    def test_plan_validates_every_boundary_and_duplicate_fields(self):
        self.assertEqual(INSTALLER.parse_plan(encoded(plan())), plan())
        self.assertEqual(INSTALLER.parse_plan(encoded(plan(True))), plan(True))
        invalid = []
        for field, value in (("schema", True), ("sshPort", True), ("sshPort", 0),
                             ("ipv4", "127.0.0.1"), ("ipv4", "192.168.1.1"),
                             ("ipv4", "192.000.2.10"), ("ipv4", "192.0.2.10;touch /tmp/a"),
                             ("domain", "a.example;touch /tmp/a"), ("domain", "A.EXAMPLE"),
                             ("domain", "192.0.2.10"), ("domain", "a..example")):
            value_plan = plan()
            value_plan[field] = value
            invalid.append(value_plan)
        for selections in ([], [{"protocol": 1, "port": 443}],
                           [{"protocol": 3, "port": 22}], [{"protocol": 4, "port": False}],
                           [{"protocol": 3, "port": 443}, {"protocol": 3, "port": 444}],
                           [{"protocol": 3, "port": 443}, {"protocol": 4, "port": 443}]):
            value_plan = plan()
            value_plan["selections"] = selections
            invalid.append(value_plan)
        bad_tls = plan(True)
        bad_tls["selections"][1]["port"] = 80
        invalid.append(bad_tls)
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(INSTALLER.InstallFailure):
                INSTALLER.parse_plan(encoded(value))
        for raw in (b'{"schema":1,"schema":1}', b'[]', b'null', b'"x"'):
            with self.assertRaises(INSTALLER.InstallFailure):
                INSTALLER.parse_plan(base64.b64encode(raw).decode("ascii"))

    def test_preflight_is_read_only_and_checks_tcp_udp_and_http(self):
        reply = self.invoke("preflight")
        self.assertTrue(all(reply.values()))
        self.assertEqual(self.host.commands, [])
        self.assertEqual(self.host.downloads, [])
        self.assertEqual(self.host.writes, {})
        self.host.busy.add((8388, True))
        self.assertFalse(self.invoke("preflight")["portsAvailable"])
        self.host.busy.clear()
        self.host.busy.add((80, False))
        self.assertFalse(self.invoke("preflight", plan(True))["portsAvailable"])

    def test_every_existing_install_path_rejects_before_mutation(self):
        conflicts = list(INSTALLER.CONFLICT_PATHS) + [INSTALLER.RENEW_HOOK,
            "/etc/letsencrypt/live/vpn.example", "/etc/letsencrypt/renewal/vpn.example.conf"]
        for path in conflicts:
            with self.subTest(path=path):
                host = FakeHost()
                host.paths.add(path)
                result = self.invoke("install", plan(True), host)
                self.assertEqual(result, {"schema": 1, "completed": False,
                                          "error": "preflight_rejected", "changed": False})
                self.assertEqual(host.commands, [])
                self.assertEqual(host.writes, {})

    def test_unsupported_or_nonroot_host_never_mutates(self):
        for attribute, value in (("root", False), ("supported_platform", False), ("arch", "i386")):
            with self.subTest(attribute=attribute):
                host = FakeHost()
                setattr(host, attribute, value)
                self.assertFalse(self.invoke("install", host=host)["changed"])
                self.assertEqual(host.commands, [])

    def test_bundle_hash_is_independent_and_checked_before_binary_write(self):
        self.host.payload += b"modified-after-pin"
        result = self.invoke("install")
        self.assertEqual(result["error"], "bundle_hash_mismatch")
        self.assertTrue(result["changed"])
        self.assertEqual(self.host.writes, {})
        self.assertEqual(self.host.downloads, ["https://github.com/XTLS/Xray-core/releases/download/v" +
                                             INSTALLER.XRAY_VERSION + "/Xray-linux-64.zip"])

    def test_archive_validation_rejects_duplicates_symlinks_and_non_elf(self):
        for payload in (archive(duplicate=True), archive(symlink=True), archive(b"script"), b"not a zip"):
            with self.subTest(payload=payload[:10]), self.assertRaises(INSTALLER.InstallFailure):
                INSTALLER.verified_binary(payload, hashlib.sha256(payload).hexdigest())
        self.assertEqual(INSTALLER.verified_binary(self.host.payload,
            hashlib.sha256(self.host.payload).hexdigest()), b"\x7fELFsynthetic-xray-test-binary")

    def test_successful_default_install_emits_matching_keys_after_health(self):
        result = self.invoke("install")
        self.assertTrue(result["completed"])
        self.assertEqual([key["protocol"] for key in result["keys"]], [3, 4])
        self.assertTrue(result["keys"][0]["shareLink"].startswith("vless://"))
        self.assertIn("@192.0.2.10:443?", result["keys"][0]["shareLink"])
        self.assertIn("security=reality", result["keys"][0]["shareLink"])
        self.assertIn("sni=" + INSTALLER.REALITY_SERVER_NAME, result["keys"][0]["shareLink"])
        ss = result["keys"][1]["shareLink"]
        credential = ss.removeprefix("ss://").split("@")[0]
        method, encoded_password = credential.split(":", 1)
        password = urllib.parse.unquote(encoded_password)
        self.assertEqual(method, "2022-blake3-aes-256-gcm")
        self.assertIn("%3D", encoded_password)
        self.assertEqual(len(base64.b64decode(password, validate=True)), 32)
        config = json.loads(self.host.writes[INSTALLER.CONFIG])
        self.assertEqual(config["inbounds"][1]["settings"]["password"], password)
        self.assertEqual(config["outbounds"], [{"protocol": "freedom", "tag": "direct"}])
        self.assertEqual(self.host.directories[INSTALLER.BINARY_DIR], 0o755)
        self.assertEqual(self.host.modes[INSTALLER.CONFIG], 0o600)
        self.assertEqual(self.host.modes[INSTALLER.CONFIG_DIR + "/keys.json"], 0o600)
        self.assertGreater(self.host.health_checks, 0)
        self.assertNotIn(INSTALLER.CONFIG_DIR + "/validation.json", self.host.writes)
        self.assertNotIn(INSTALLER.RENEW_HOOK, self.host.writes)
        self.assertIn("DynamicUser=yes", self.host.writes[INSTALLER.UNIT])
        self.assertIn("LoadCredential=config.json:", self.host.writes[INSTALLER.UNIT])
        self.assertEqual(set(self.host.writes), {INSTALLER.BINARY, INSTALLER.CONFIG, INSTALLER.UNIT,
                                               INSTALLER.CONFIG_DIR + "/keys.json"})

    def test_tls_installs_certificate_and_durable_renewal_without_shell_input(self):
        result = self.invoke("install", plan(True))
        self.assertTrue(result["completed"])
        calls = [args for args, _, _ in self.host.commands]
        certbot = next(args for args in calls if args[0] == "/usr/bin/certbot")
        self.assertIn("--standalone", certbot)
        self.assertEqual(certbot[-2:], ["-d", "vpn.example"])
        self.assertIn(["/usr/bin/systemctl", "enable", "--now", "certbot.timer"], calls)
        self.assertIn("try-restart " + INSTALLER.UNIT_NAME, self.host.writes[INSTALLER.RENEW_HOOK])
        self.assertEqual(self.host.modes[INSTALLER.RENEW_HOOK], 0o700)
        unit = self.host.writes[INSTALLER.UNIT]
        self.assertIn("LoadCredential=privkey.pem:/etc/letsencrypt/live/vpn.example/privkey.pem", unit)
        vmess_link = next(key["shareLink"] for key in result["keys"] if key["protocol"] == 1)
        vmess = json.loads(base64.b64decode(vmess_link.removeprefix("vmess://")))
        self.assertEqual((vmess["add"], vmess["port"], vmess["sni"], vmess["tls"]),
                         ("192.0.2.10", "8443", "vpn.example", "tls"))
        trojan_link = next(key["shareLink"] for key in result["keys"] if key["protocol"] == 2)
        self.assertIn("@192.0.2.10:9443?type=tcp&security=tls&sni=vpn.example", trojan_link)
        config = json.loads(self.host.writes[INSTALLER.CONFIG])
        self.assertTrue(config["inbounds"][2]["streamSettings"]["tlsSettings"]["certificates"][0]
                        ["keyFile"].startswith("/run/credentials/"))
        self.assertTrue(all(isinstance(args, list) for args in calls))

    def test_unhealthy_server_never_returns_credentials_or_claims_rollback(self):
        self.host.healthy_result = False
        result = self.invoke("install")
        self.assertEqual(result, {"schema": 1, "completed": False,
                                  "error": "health_check_failed", "changed": True})
        self.assertEqual(self.host.health_checks, 40)
        self.assertNotIn(INSTALLER.CONFIG_DIR + "/keys.json", self.host.writes)

    def test_timeout_and_unexpected_exceptions_have_fixed_secret_free_errors(self):
        self.host.fail_command = lambda _args: True
        self.assertEqual(self.invoke("install")["error"], "timeout")
        with mock.patch.object(self.host, "run", side_effect=RuntimeError("synthetic-password-do-not-echo")):
            result = self.invoke("install")
        self.assertEqual(result["error"], "installation_failed")
        self.assertNotIn("synthetic-password", json.dumps(result))

    def test_invalid_request_uses_single_bounded_reply(self):
        for args in ([], ["install"], ["arbitrary", encoded(plan())], ["install", "not-base64"]):
            output = io.StringIO()
            INSTALLER.main(args, self.host, output)
            self.assertFalse(json.loads(output.getvalue())["completed"])
            self.assertEqual(len(output.getvalue().splitlines()), 1)
            self.assertEqual(self.host.commands, [])

    def test_host_platform_allowlist_is_exact(self):
        host = INSTALLER.Host()
        with mock.patch.object(host, "architecture", return_value="x86_64"), \
                mock.patch.object(host, "exists", return_value=True), \
                mock.patch.object(INSTALLER.platform, "system", return_value="Linux"):
            for os_id, version, accepted in (("debian", "12", True), ("debian", "13", True),
                    ("ubuntu", "22.04", True), ("ubuntu", "24.04", True),
                    ("ubuntu", "20.04", False), ("debian", "11", False), ("alpine", "3.20", False)):
                with self.subTest(os_id=os_id, version=version), mock.patch.object(host, "read",
                        return_value='ID=' + os_id + '\nVERSION_ID="' + version + '"\n'):
                    self.assertEqual(host.supported(), accepted)

    def test_host_health_requires_this_units_pid_and_all_tcp_udp_socket_inodes(self):
        host = INSTALLER.Host()
        def read(path):
            if path == "/proc/net/tcp":
                return "header\n0: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 111\n" + \
                       "1: 00000000:20C4 00000000:0000 0A 0 0 0 0 0 222\n"
            if path == "/proc/net/udp":
                return "header\n0: 00000000:20C4 00000000:0000 07 0 0 0 0 0 333\n"
            return "header\n"
        def run(args, *_args, **_kwargs):
            return "123\n" if "show" in args else ""
        with mock.patch.object(host, "run", side_effect=run), \
                mock.patch.object(host, "read", side_effect=read), \
                mock.patch.object(host, "exists", return_value=True), \
                mock.patch.object(INSTALLER.os, "listdir", return_value=["0", "1", "2"]), \
                mock.patch.object(INSTALLER.os, "readlink", side_effect=["socket:[111]", "socket:[222]", "socket:[333]"]):
            self.assertTrue(host.healthy(plan()["selections"]))
        with mock.patch.object(host, "run", side_effect=run), \
                mock.patch.object(host, "read", side_effect=read), \
                mock.patch.object(host, "exists", return_value=True), \
                mock.patch.object(INSTALLER.os, "listdir", return_value=["0", "1", "2"]), \
                mock.patch.object(INSTALLER.os, "readlink", side_effect=["socket:[111]", "socket:[222]", "socket:[999]"]):
            self.assertFalse(host.healthy(plan()["selections"]))

    def test_host_command_timeout_kills_only_owned_process_group(self):
        host = INSTALLER.Host()
        process = mock.Mock()
        process.pid = 12345
        process.communicate.side_effect = subprocess.TimeoutExpired("fixed", 1)
        process.poll.return_value = None
        with mock.patch.object(INSTALLER.subprocess, "Popen", return_value=process) as launch, \
                mock.patch.object(INSTALLER.os, "killpg", create=True) as kill, \
                mock.patch.object(INSTALLER.signal, "SIGKILL", 9, create=True):
            with self.assertRaises(INSTALLER.InstallFailure) as failure:
                host.run(["/usr/bin/apt-get", "update"], 1)
            self.assertEqual(failure.exception.code, "timeout")
            self.assertEqual(kill.call_args.args[0], process.pid)
            process.wait.assert_called_once()
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            self.assertEqual(launch.call_args.kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(launch.call_args.kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(launch.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_real_host_path_arms_and_restores_global_watchdog_without_system_effects(self):
        output = io.StringIO()
        with mock.patch.object(INSTALLER, "Host", return_value=self.host), \
                mock.patch.object(INSTALLER.signal, "SIGALRM", 14, create=True), \
                mock.patch.object(INSTALLER.signal, "signal", return_value="previous-handler") as handler, \
                mock.patch.object(INSTALLER.signal, "alarm", create=True) as alarm:
            INSTALLER.main(["preflight", encoded(plan())], output=output)
            self.assertEqual(alarm.call_args_list, [mock.call(540), mock.call(0)])
            self.assertEqual(handler.call_args_list[-1], mock.call(14, "previous-handler"))
            watchdog = handler.call_args_list[0].args[1]
            with self.assertRaises(INSTALLER.InstallFailure) as failure:
                watchdog(14, None)
            self.assertEqual(failure.exception.code, "timeout")
        self.assertEqual(self.host.commands, [])
        self.assertEqual(self.host.writes, {})

    def test_cross_language_fixture_contains_all_generated_protocols_and_stays_in_item(self):
        destination = RESOURCE.parents[2] / "roadmap-work" / "items" / "p2-pool-3-installer" / "synthetic-fixture.json"
        opened = mock.mock_open()
        with mock.patch.object(Path, "open", opened), \
                mock.patch.object(INSTALLER, "Host", side_effect=AssertionError("no real host")):
            write_fixture(destination)
        payload = json.loads(opened.return_value.write.call_args.args[0])
        self.assertTrue(payload["completed"])
        self.assertEqual([key["protocol"] for key in payload["keys"]], [3, 4, 1, 2])
        self.assertEqual(opened.call_args.args[0], "x")
        with mock.patch.object(Path, "open", side_effect=AssertionError("no outside write")):
            for outside in (RESOURCE, destination.parent / ".." / "outside.json",
                            destination.with_suffix(".txt")):
                with self.subTest(outside=outside), self.assertRaises(ValueError):
                    write_fixture(outside)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--write-fixture":
        write_fixture(sys.argv[2])
    else:
        unittest.main()
