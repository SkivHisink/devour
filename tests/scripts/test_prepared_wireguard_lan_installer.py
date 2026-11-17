"""Offline prepared installer tests. All host/firewall/service commands are fake."""
import base64
import gzip
import hashlib
import importlib.util
import importlib
import io
import json
from pathlib import Path
import sys
import socket
import types
import builtins
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'resources' / 'self-hosted' / 'enable-wireguard-lan.py'
SPEC = importlib.util.spec_from_file_location('prepared_wg_installer', SOURCE)
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)
KEY = base64.b64encode(b'A' * 32).decode('ascii')
RESTORE = '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n'


def plan(isolation=False):
    return {'schema': 1, 'ipv4': '192.0.2.51', 'sshPort': 22, 'domain': '', 'selections': [],
            'mode': 'prepared_wireguard_lan', 'deploymentId': '11111111-1111-4111-8111-111111111111',
            'entryCode': 'own', 'enableDefaultIsolation': isolation}


def server(isolation=False):
    return {'deploymentId': plan()['deploymentId'], 'entryCode': 'own', 'controlIpv4': '10.22.0.1',
            'controlPort': 8462, 'serverPublicKey': KEY, 'endpointIpv4': '192.0.2.51',
            'endpointPort': 51820, 'isolationEnabled': isolation}


def bundle(extra=None):
    paths = (installer.DAEMON, installer.SERVICE, installer.GUARD_SERVICE, installer.GUARD_DROPIN,
             'client_api/__init__.py', 'client_api/self_hosted_local_network.py',
             'client_api/store.py', 'client_api/crypto.py',
             'server_files/entry_control/devour_local_networks.py',
             'server_files/entry_control/devour_local_network_firewall.py')
    files = {name: {'sha256': hashlib.sha256(b'# synthetic public source\n').hexdigest(),
                    'data': base64.b64encode(b'# synthetic public source\n').decode('ascii')}
             for name in paths}
    if extra:
        files.update(extra)
    return gzip.compress(json.dumps({'schema': 1, 'files': files}).encode('ascii'), mtime=0)


class FakeHost:
    def __init__(self):
        self.commands = []
        self.allowed = (base64.b64encode(b'B' * 32).decode() + '\t10.22.0.2/32\n' +
                        base64.b64encode(b'C' * 32).decode() + '\t10.22.0.3/32')

    def run(self, args):
        self.commands.append(args)
        if args == ['ip', '-j', 'link', 'show']:
            return '[{"ifname":"wg0"}]'
        if args[0] == 'ip':
            return '[{"ifname":"wg0","addr_info":[{"family":"inet","local":"10.22.0.1"}]}]'
        if args == ['wg', 'show', 'wg0', 'public-key']:
            return KEY
        if args == ['wg', 'show', 'wg0', 'listen-port']:
            return '51820'
        if args == ['wg', 'show', 'wg0', 'allowed-ips']:
            return self.allowed
        if args[0] in ('iptables', 'ip6tables'):
            return '-P FORWARD ACCEPT'
        if args == ['ipset', '-n', 'list']:
            return ''
        raise AssertionError('Unexpected host command ' + repr(args))


class PreparedInstallerTests(unittest.TestCase):
    def real_bundle_files(self):
        return installer.decode_bundle((ROOT / 'resources' / 'self-hosted' /
                                        'local-network-bundle.json.gz').read_bytes())

    def preflight(self, host, **overrides):
        with patch.object(installer.platform, 'system', return_value='Linux'), \
                patch.object(installer.os, 'geteuid', return_value=0, create=True), \
                patch.object(installer.shutil, 'which', side_effect=lambda name: None if overrides.get('missing') == name else name), \
                patch.object(installer.os, 'access', return_value=True), \
                patch.object(installer, 'exists', return_value=False), \
                patch.object(installer, 'run', side_effect=host.run), \
                patch.object(Path, 'is_dir', return_value=True), \
                patch.object(Path, 'read_text', return_value='header\n'), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('preflight wrote a directory')), \
                patch.object(installer, 'write_new', side_effect=AssertionError('preflight wrote a file')):
            return installer.preflight(plan())

    def test_read_only_preflight_binds_public_identity(self):
        host = FakeHost()
        self.assertEqual(self.preflight(host), server())
        for command in host.commands:
            self.assertNotIn('private-key', command)
            self.assertNotIn('dump', command)
            self.assertNotIn('-A', command)
            self.assertNotIn('-I', command)
            self.assertNotIn('systemctl', command)

    def test_missing_tool_and_ambiguous_peers_fail_before_any_write(self):
        host = FakeHost()
        with self.assertRaises(installer.Failure) as failure:
            self.preflight(host, missing='ipset')
        self.assertEqual(failure.exception.code, 'tools')
        self.assertEqual(host.commands, [])
        for invalid in ('', host.allowed.replace('/32', '/24'), host.allowed + '\n' + host.allowed.splitlines()[0]):
            host = FakeHost()
            host.allowed = invalid
            with self.assertRaises(installer.Failure) as failure:
                self.preflight(host)
            self.assertEqual(failure.exception.code, 'peers')

    def test_separate_plan_rejects_hooks_xray_and_unknown_fields(self):
        for extra in ({'selections': [{'protocol': 3, 'port': 443}]}, {'domain': 'vpn.example'},
                      {'mode': 'fresh_xray'}, {'PostUp': 'false'}, {'enableDefaultIsolation': 'true'}):
            value = {**plan(), **extra}
            encoded = base64.b64encode(json.dumps(value).encode()).decode()
            with self.assertRaises(installer.Failure):
                installer.parse_plan(encoded)
        for entry in ('own-entry', 'own_entry', 'a' * 32):
            value = {**plan(), 'entryCode': entry}
            encoded = base64.b64encode(json.dumps(value).encode()).decode()
            self.assertEqual(installer.parse_plan(encoded)['entryCode'], entry)
        for entry in ('_entry', '-entry', 'a' * 33):
            value = {**plan(), 'entryCode': entry}
            encoded = base64.b64encode(json.dumps(value).encode()).decode()
            with self.assertRaises(installer.Failure):
                installer.parse_plan(encoded)

    def test_bundle_refuses_traversal_tampering_and_secret_paths(self):
        artifact = {'sha256': hashlib.sha256(b'fixture').hexdigest(), 'data': base64.b64encode(b'fixture').decode()}
        for name in ('../outside.py', 'client_api/../../outside.py', '/absolute.py',
                     'client_api/.env', 'secrets/fixture.py', 'client_api/token.key'):
            with self.assertRaises(installer.Failure):
                installer.decode_bundle(bundle({name: artifact}))
        artifact['sha256'] = '0' * 64
        with self.assertRaises(installer.Failure):
            installer.decode_bundle(bundle({'client_api/additional.py': artifact}))
        self.assertIn(installer.DAEMON, installer.decode_bundle(bundle()))

    def test_install_writes_only_dedicated_targets_and_guards_before_service(self):
        temporary = ROOT / 'out' / 'diag' / 'tmp' / 'prepared-wireguard-lan-tests'
        temporary.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary) as folder:
            base = Path(folder)
            commands = []
            value = plan()
            value['expectedServer'] = server()
            with patch.object(installer, 'LIB', base / 'lib'), patch.object(installer, 'ETC', base / 'etc'), \
                    patch.object(installer, 'STATE', base / 'state'), patch.object(installer, 'UNIT', base / 'unit'), \
                    patch.object(installer, 'GUARD_UNIT', base / 'guard'), \
                    patch.object(installer, 'WG_DROPIN', base / 'dropin' / 'guard.conf'), \
                    patch.object(installer, 'preflight', return_value=server()), \
                    patch.object(installer, 'run', side_effect=lambda command: commands.append(command) or ''):
                self.assertEqual(installer.install(value, bundle()), server())
                config = json.loads((base / 'etc' / 'config.json').read_text())
                self.assertEqual(config['server_public_key'], KEY)
                self.assertFalse(config['isolation_enabled'])
                self.assertNotIn('private', json.dumps(config).lower())
            bootstrap = next(index for index, command in enumerate(commands) if '--bootstrap-isolation' in command)
            start = next(index for index, command in enumerate(commands) if '--now' in command)
            self.assertLess(bootstrap, start)
            self.assertEqual(commands[-1], ['systemctl', 'is-active', '--quiet', installer.UNIT_NAME])

    def test_binding_change_or_bad_bundle_never_creates_target(self):
        value = plan()
        value['expectedServer'] = {**server(), 'serverPublicKey': base64.b64encode(b'Z' * 32).decode()}
        with patch.object(installer, 'preflight', return_value=server()), \
                patch.object(Path, 'mkdir', side_effect=AssertionError('identity mismatch wrote targets')):
            with self.assertRaises(installer.Failure) as failure:
                installer.install(value, bundle())
            self.assertEqual(failure.exception.code, 'binding_changed')

    def test_execstart_contract_rejects_shell_echo_comments_and_second_command(self):
        executable = '/usr/bin/python3'
        arguments = ['-B', '/owned/daemon.py', '--apply']
        good = '{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B /owned/daemon.py --apply ; ignore_errors=no ; pid=0 ; }'
        self.assertTrue(installer.exact_execstart(good, executable, arguments))
        for bad in (good.replace('path=/usr/bin/python3', 'path=/bin/sh'),
                    good.replace('argv[]=/usr/bin/python3', 'argv[]=/bin/echo /usr/bin/python3'),
                    good + ' ' + good, good.replace(' --apply', ' --apply --comment extra'),
                    good.replace('ignore_errors=no', 'ignore_errors=yes')):
            self.assertFalse(installer.exact_execstart(bad, executable, arguments))

    def test_isolation_preflight_rejects_harmless_text_in_unrelated_unit(self):
        contract = {'schema': 1, 'wireguard_unit': 'wg-quick@wg0.service',
                    'firewall_loader_unit': 'prepared-firewall.service', 'all_firewall_loaders_managed': True}
        expected = ['/usr/bin/python3', '-B', str(installer.LIB / installer.DAEMON), '--config',
                    str(installer.ETC / 'config.json'), '--restore-ipv4', installer.RESTORE4,
                    '--restore-ipv6', installer.RESTORE6, '--apply']
        harmless = '{ path=/bin/echo ; argv[]=' + ' '.join(expected) + ' ; ignore_errors=no ; pid=0 ; }'
        with patch.object(installer, 'root_owned_file'), \
                patch.object(installer.shutil, 'which', side_effect=lambda name: name), \
                patch.object(Path, 'stat', return_value=types.SimpleNamespace(st_mode=0o100600)), \
                patch.object(Path, 'read_text', return_value=json.dumps(contract)), \
                patch.object(installer, 'run', side_effect=['/etc/systemd/system/prepared-firewall.service', harmless]), \
                patch.object(installer, 'write_new', side_effect=AssertionError('preflight changed target')):
            with self.assertRaises(installer.Failure) as failure:
                installer.isolation_preflight()
            self.assertEqual(failure.exception.code, 'isolation_guard')

    def test_isolation_needs_both_restore_executables_before_writes(self):
        for missing in ('iptables-restore', 'ip6tables-restore'):
            with self.subTest(missing=missing), \
                    patch.object(installer.shutil, 'which', side_effect=lambda name: None if name == missing else name), \
                    patch.object(installer, 'root_owned_file', side_effect=AssertionError('missing tool inspected target')), \
                    patch.object(installer, 'run', side_effect=AssertionError('missing tool ran a command')), \
                    patch.object(installer, 'write_new', side_effect=AssertionError('missing tool wrote target')):
                with self.assertRaises(installer.Failure) as failure:
                    installer.isolation_preflight(self.real_bundle_files())
                self.assertEqual(failure.exception.code, 'isolation_guard')

    def test_missing_cryptography_is_actionable_before_any_command(self):
        original = builtins.__import__

        def import_without_cryptography(name, *args, **kwargs):
            if name.startswith('cryptography'):
                raise ImportError()
            return original(name, *args, **kwargs)

        host = FakeHost()
        with patch.object(builtins, '__import__', side_effect=import_without_cryptography):
            with self.assertRaises(installer.Failure) as failure:
                self.preflight(host)
        self.assertEqual(failure.exception.code, 'cryptography')
        self.assertEqual(host.commands, [])

    def test_bundled_restore_validator_is_actual_pure_code_and_restores_modules(self):
        files = self.real_bundle_files()
        original = types.ModuleType('previous-firewall-module')
        with patch.dict(sys.modules, {'devour_local_networks': original}), \
                patch.object(socket, 'socket', side_effect=AssertionError('validation opened a socket')), \
                patch.object(installer.subprocess, 'run', side_effect=AssertionError('validation ran a command')), \
                patch.object(installer, 'read_restore', side_effect=[RESTORE, RESTORE]) as reads:
            installer.validate_restore_inputs(files)
            self.assertIs(sys.modules['devour_local_networks'], original)
            self.assertEqual([call.args[0] for call in reads.call_args_list], [installer.RESTORE4, installer.RESTORE6])
            validate = installer.bundled_restore_validator(files)
            self.assertIn(':RBLN_V1 - [0:0]', validate(RESTORE))
            self.assertIs(sys.modules['devour_local_networks'], original)
        with patch.dict(sys.modules, {'devour_local_networks': original}):
            with self.assertRaises(installer.Failure):
                installer.bundled_restore_validator({})
            self.assertIs(sys.modules['devour_local_networks'], original)

    def test_missing_or_malformed_restore_inputs_abort_install_before_writes(self):
        files = self.real_bundle_files()
        compressed = (ROOT / 'resources' / 'self-hosted' / 'local-network-bundle.json.gz').read_bytes()
        value = plan(True)
        value['expectedServer'] = server(True)

        def preflight_with_actual_restore_validation(_plan, bundled):
            installer.validate_restore_inputs(bundled)
            return server(True)

        for failure in (FileNotFoundError('missing public restore fixture'),
                        ['*nat\nCOMMIT\n', RESTORE], [RESTORE, '*filter\n:FORWARD ACCEPT [0:0]\n'],
                        [RESTORE, '*filter\n:FORWARD ACCEPT [0:0]\n-F FORWARD\nCOMMIT\n']):
            with self.subTest(failure=repr(failure)), \
                    patch.object(installer, 'preflight', side_effect=preflight_with_actual_restore_validation), \
                    patch.object(installer, 'read_restore', side_effect=failure), \
                    patch.object(Path, 'mkdir', side_effect=AssertionError('bad restore input created a target')), \
                    patch.object(installer, 'write_new', side_effect=AssertionError('bad restore input wrote a target')), \
                    patch.object(installer, 'run', side_effect=AssertionError('bad restore input changed host')):
                with self.assertRaises(installer.Failure) as raised:
                    installer.install(value, compressed)
                self.assertEqual(raised.exception.code, 'isolation_guard')

    def test_restore_reader_rejects_nonprivate_nonregular_unowned_oversize_and_bad_utf8(self):
        class FakeStream(io.BytesIO):
            def fileno(self):
                return 42

        for mode, uid, size, data in ((0o100644, 0, len(RESTORE), RESTORE.encode()),
                                     (0o100700, 0, len(RESTORE), RESTORE.encode()),
                                     (0o100000, 0, len(RESTORE), RESTORE.encode()),
                                     (0o100600, 1000, len(RESTORE), RESTORE.encode()),
                                     (0o120600, 0, len(RESTORE), RESTORE.encode()),
                                     (0o010600, 0, len(RESTORE), RESTORE.encode()),
                                     (0o100600, 0, installer.MAX_RESTORE + 1, b'x'),
                                     (0o100600, 0, 1, b'\xff')):
            with self.subTest(mode=oct(mode), uid=uid, size=size), \
                    patch.object(installer.os, 'open', return_value=42), \
                    patch.object(installer.os, 'fdopen', return_value=FakeStream(data)), \
                    patch.object(installer.os, 'fstat', return_value=types.SimpleNamespace(
                        st_mode=mode, st_uid=uid, st_size=size)):
                with self.assertRaises((installer.Failure, UnicodeError)):
                    installer.read_restore(installer.RESTORE4)
        with patch.object(installer.os, 'open', side_effect=OSError('symlink refused')):
            with self.assertRaises(OSError):
                installer.read_restore(installer.RESTORE4)

    def test_no_package_download_shell_hooks_or_private_peer_read(self):
        source = SOURCE.read_text()
        for forbidden in ('apt-get', 'urllib', 'pip install', 'curl ', 'wget ', "'dump'", "'private-key'", 'shell=True'):
            self.assertNotIn(forbidden, source)

    def test_bundled_sources_import_without_server_checkout_network_or_processes(self):
        resource = ROOT / 'resources' / 'self-hosted' / 'local-network-bundle.json.gz'
        files = installer.decode_bundle(resource.read_bytes())
        temporary = ROOT / 'out' / 'diag' / 'tmp' / 'prepared-wireguard-lan-tests'
        temporary.mkdir(parents=True, exist_ok=True)
        before_path = sys.path[:]
        existing = {name: module for name, module in sys.modules.items()
                    if name == 'client_api' or name.startswith('client_api.') or name.startswith('devour_local_network')}
        try:
            with tempfile.TemporaryDirectory(dir=temporary) as folder:
                base = Path(folder)
                for name, data in files.items():
                    target = base / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                for name in existing:
                    sys.modules.pop(name, None)
                sys.path.insert(0, str(base))
                sys.path.insert(0, str(base / 'server_files' / 'entry_control'))
                with patch.object(socket, 'socket', side_effect=AssertionError('bundle import opened a socket')), \
                        patch.object(installer.subprocess, 'run', side_effect=AssertionError('bundle import ran a process')):
                    module = importlib.import_module('client_api.self_hosted_local_network')
                    self.assertTrue(Path(module.__file__).is_relative_to(base))
                    spec = importlib.util.spec_from_file_location('own_bundle_daemon', base / installer.DAEMON)
                    daemon = importlib.util.module_from_spec(spec)
                    sys.modules[spec.name] = daemon
                    spec.loader.exec_module(daemon)
                    self.assertTrue(Path(daemon.__file__).is_relative_to(base))
        finally:
            for name in list(sys.modules):
                if name == 'client_api' or name.startswith('client_api.') or name.startswith('devour_local_network') or name == 'own_bundle_daemon':
                    sys.modules.pop(name, None)
            sys.modules.update(existing)
            sys.path[:] = before_path


if __name__ == '__main__':
    unittest.main()
