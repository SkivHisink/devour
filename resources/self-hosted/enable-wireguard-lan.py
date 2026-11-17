#!/usr/bin/env python3
"""Prepared WG deployment only. Import is inert; preflight is read-only.

No peer/private configuration is read or returned. The supplied bundle contains
only reviewed project Python/SQL/service files, never packages or credentials.
"""
import base64
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import types
import uuid

LIB = Path('/usr/local/lib/devour-self-hosted-local-network')
ETC = Path('/etc/devour-self-hosted-local-network')
STATE = Path('/var/lib/devour-self-hosted-local-network')
UNIT_NAME = 'devour-self-hosted-local-network.service'
UNIT = Path('/etc/systemd/system') / UNIT_NAME
DAEMON = 'server_files/entry_control/devour_self_hosted_local_network.py'
SERVICE = 'server_files/entry_control/devour-self-hosted-local-network.service'
GUARD_SERVICE = 'server_files/entry_control/devour-self-hosted-local-network-guard.service'
GUARD_DROPIN = 'server_files/entry_control/wg-quick-self-hosted-local-network-guard.conf'
GUARD_UNIT = Path('/etc/systemd/system/devour-self-hosted-local-network-guard.service')
WG_DROPIN = Path('/etc/systemd/system/wg-quick@wg0.service.d/devour-self-hosted-local-network.conf')
PREPARED_CONTRACT = Path('/etc/devour-self-hosted-local-network-prepared.json')
RESTORE4 = '/etc/devour-self-hosted-local-network-restore/ipv4.rules'
RESTORE6 = '/etc/devour-self-hosted-local-network-restore/ipv6.rules'
MAX_BUNDLE = 2 * 1024 * 1024
MAX_EXPANDED = 6 * 1024 * 1024
MAX_RESTORE = 8 * 1024 * 1024
TOOLS = ('python3', 'wg', 'ip', 'iptables', 'ip6tables', 'ipset', 'flock', 'systemctl', 'systemd-analyze')


class Failure(Exception):
    def __init__(self, code):
        self.code = code


def compact(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Failure('bundle')
        result[key] = value
    return result


def public_key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode('ascii') != value:
            raise ValueError()
        return value
    except (ValueError, TypeError):
        raise Failure('wg0') from None


def private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if str(address) != value or not any(address in ipaddress.IPv4Network(cidr)
                                     for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError()
    return address


def parse_plan(encoded):
    try:
        if len(encoded) > 8192:
            raise ValueError()
        raw = base64.b64decode(encoded, validate=True)
        if base64.b64encode(raw).decode('ascii') != encoded:
            raise ValueError()
        plan = json.loads(raw, object_pairs_hook=unique_object)
        allowed = {'schema', 'ipv4', 'sshPort', 'domain', 'selections', 'mode',
                   'deploymentId', 'entryCode', 'enableDefaultIsolation', 'expectedServer'}
        if set(plan) - allowed or plan['schema'] != 1 or plan['mode'] != 'prepared_wireguard_lan':
            raise ValueError()
        if str(uuid.UUID(plan['deploymentId'])) != plan['deploymentId']:
            raise ValueError()
        if not re.fullmatch('[a-z0-9][a-z0-9_-]{0,31}', plan['entryCode']):
            raise ValueError()
        address = ipaddress.IPv4Address(plan['ipv4'])
        if str(address) != plan['ipv4'] or address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError()
        if any(address in ipaddress.IPv4Network(cidr) for cidr in
               ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10')):
            raise ValueError()
        if type(plan['sshPort']) is not int or not 1 <= plan['sshPort'] <= 65535:
            raise ValueError()
        if plan['domain'] or plan['selections'] or type(plan['enableDefaultIsolation']) is not bool:
            raise ValueError()
        return plan
    except (KeyError, ValueError, TypeError, json.JSONDecodeError):
        raise Failure('binding_changed') from None


def run(args):
    """Fixed argv only; discard stderr so no raw process output reaches UI."""
    try:
        result = subprocess.run(args, capture_output=True, timeout=15, check=False,
                                env={**os.environ, 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
        if result.returncode or len(result.stdout) > 512 * 1024:
            raise Failure('wg0')
        return result.stdout.decode('ascii').strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise Failure('wg0') from None


def exists(path):
    return path.exists() or path.is_symlink()


def root_owned_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise Failure('isolation_guard')


def exact_execstart(value, executable, arguments):
    # systemctl's property encoding is accepted only for one direct command.
    # A shell/echo/extra command containing the expected text is insufficient.
    match = re.fullmatch(r'\{ path=([^;{}]+) ; argv\[\]=([^;{}]+) ; ignore_errors=no ; [^{}]*\}', value)
    return bool(match and match.group(1).strip() == executable and
                match.group(2).strip().split(' ') == [executable, *arguments])


def bundled_restore_validator(files):
    """Load reviewed pure validation code in memory, before any deployment.

    The two source modules have inert imports and guarded main entry points.
    No temporary source file, subprocess or installed daemon is required.
    """
    names = ('devour_local_networks', 'devour_local_network_firewall')
    previous = {name: sys.modules.get(name) for name in names}
    try:
        if not isinstance(files, dict):
            raise Failure('isolation_guard')
        for name in names:
            path = 'server_files/entry_control/' + name + '.py'
            module = types.ModuleType(name)
            module.__file__ = 'embedded/' + path
            sys.modules[name] = module
            exec(compile(files[path], module.__file__, 'exec'), module.__dict__)
        return sys.modules[names[1]].guarded_restore
    except (KeyError, AttributeError, SyntaxError, ImportError, TypeError):
        raise Failure('isolation_guard') from None
    finally:
        for name, original in previous.items():
            if original is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = original


def read_restore(path):
    # Refuse links/FIFOs/devices and group/world-readable files before reading.
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or \
                not 0 < info.st_size <= MAX_RESTORE:
            raise Failure('isolation_guard')
        raw = stream.read(MAX_RESTORE + 1)
        if len(raw) > MAX_RESTORE:
            raise Failure('isolation_guard')
        return raw.decode('utf-8', errors='strict')


def validate_restore_inputs(files):
    try:
        validate = bundled_restore_validator(files)
        # Validate BOTH complete save documents before any file/service write.
        for path in (RESTORE4, RESTORE6):
            validate(read_restore(path))
    except Exception:
        raise Failure('isolation_guard') from None


def isolation_preflight(files=None):
    try:
        if any(shutil.which(tool) is None for tool in ('iptables-restore', 'ip6tables-restore')):
            raise Failure('isolation_guard')
        root_owned_file(PREPARED_CONTRACT)
        if stat.S_IMODE(PREPARED_CONTRACT.stat().st_mode) != 0o600:
            raise Failure('isolation_guard')
        contract = json.loads(PREPARED_CONTRACT.read_text(encoding='ascii'), object_pairs_hook=unique_object)
        if set(contract) != {'schema', 'wireguard_unit', 'firewall_loader_unit', 'all_firewall_loaders_managed'} or \
                contract['schema'] != 1 or contract['wireguard_unit'] != 'wg-quick@wg0.service' or \
                contract['all_firewall_loaders_managed'] is not True or \
                not re.fullmatch(r'[a-zA-Z0-9_-]{1,80}\.service', contract['firewall_loader_unit']):
            raise Failure('isolation_guard')
        loader = contract['firewall_loader_unit']
        fragment = Path(run(['systemctl', 'show', loader, '--property=FragmentPath', '--value']))
        if not fragment.is_absolute():
            raise Failure('isolation_guard')
        root_owned_file(fragment)
        arguments = ['-B', str(LIB / DAEMON), '--config', str(ETC / 'config.json'),
                     '--restore-ipv4', RESTORE4, '--restore-ipv6', RESTORE6, '--apply']
        loader_command = run(['systemctl', 'show', loader, '--property=ExecStart', '--value'])
        if not exact_execstart(loader_command, '/usr/bin/python3', arguments):
            raise Failure('isolation_guard')
        validate_restore_inputs(files)
        # The accepted start command cannot compensate for a second hook that
        # restores unguarded rules before or after it, or during reload/stop.
        for unit in (loader, 'wg-quick@wg0.service'):
            for property_name in ('ExecStartPre', 'ExecStartPost', 'ExecCondition', 'ExecReload', 'ExecStopPost'):
                if run(['systemctl', 'show', unit, '--property=' + property_name, '--value']):
                    raise Failure('isolation_guard')
        # wg-quick's standard direct down command is permitted on stop. A
        # prepared loader itself must have no second stop operation.
        if run(['systemctl', 'show', loader, '--property=ExecStop', '--value']):
            raise Failure('isolation_guard')
        wg_command = run(['systemctl', 'show', 'wg-quick@wg0.service', '--property=ExecStart', '--value'])
        if not exact_execstart(wg_command, '/usr/bin/wg-quick', ['up', 'wg0']):
            raise Failure('isolation_guard')
        wg_stop = run(['systemctl', 'show', 'wg-quick@wg0.service', '--property=ExecStop', '--value'])
        if not exact_execstart(wg_stop, '/usr/bin/wg-quick', ['down', 'wg0']):
            raise Failure('isolation_guard')
    except (OSError, ValueError, KeyError, TypeError, Failure):
        raise Failure('isolation_guard') from None


def preflight(plan, files=None):
    if platform.system() != 'Linux':
        raise Failure('platform')
    if os.geteuid() != 0:
        raise Failure('root')
    if sys.version_info < (3, 9):
        raise Failure('python')
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if Ed25519PublicKey is None or hashes.SHA256 is None or AESGCM is None:
            raise ImportError()
    except ImportError:
        raise Failure('cryptography') from None
    if any(shutil.which(tool) is None for tool in TOOLS) or not os.access('/usr/bin/timeout', os.X_OK) or \
            not os.access('/usr/bin/python3', os.X_OK):
        raise Failure('tools')
    if not Path('/run/systemd/system').is_dir():
        raise Failure('systemd')
    if any(exists(path) for path in (LIB, ETC, STATE, UNIT, GUARD_UNIT, WG_DROPIN)):
        raise Failure('target_conflict')
    if exists(WG_DROPIN.parent):
        info = WG_DROPIN.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            raise Failure('target_conflict')
    if plan['enableDefaultIsolation']:
        isolation_preflight(files)
    try:
        if any(link.get('ifname') == 'awg0' for link in json.loads(run(['ip', '-j', 'link', 'show']))):
            raise ValueError()
        addresses = json.loads(run(['ip', '-j', '-4', 'address', 'show', 'dev', 'wg0']))
        if len(addresses) != 1 or addresses[0].get('ifname') != 'wg0':
            raise ValueError()
        locals_ = [item['local'] for item in addresses[0]['addr_info'] if item.get('family') == 'inet']
        if len(locals_) != 1:
            raise ValueError()
        control = str(private_ipv4(locals_[0]))
        key = public_key(run(['wg', 'show', 'wg0', 'public-key']))
        port = int(run(['wg', 'show', 'wg0', 'listen-port']))
        if not 1 <= port <= 65535:
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise Failure('wg0') from None
    peer_keys, peer_ips = set(), set()
    for row in run(['wg', 'show', 'wg0', 'allowed-ips']).splitlines():
        fields = row.split()
        if len(fields) != 2:
            raise Failure('peers')
        try:
            peer_key = public_key(fields[0])
            network = ipaddress.IPv4Network(fields[1], strict=True)
            peer_ip = str(private_ipv4(str(network.network_address)))
            if network.prefixlen != 32 or peer_ip == control or peer_key in peer_keys or peer_ip in peer_ips:
                raise ValueError()
        except (ValueError, Failure):
            raise Failure('peers') from None
        peer_keys.add(peer_key)
        peer_ips.add(peer_ip)
    if len(peer_keys) < 2:
        raise Failure('peers')
    # Inspect only: enabling LAN must not take over an existing reconciler's
    # chain ownership, nor accidentally preserve a second administrator daemon.
    for tool in ('iptables', 'ip6tables'):
        try:
            rules = run([tool, '-w', '5', '-S'])
        except Failure:
            raise Failure('tools') from None
        if 'RBLN_V1' in rules:
            raise Failure('firewall_conflict')
    try:
        run(['ipset', '-n', 'list'])
    except Failure:
        raise Failure('tools') from None
    for name in ('tcp', 'tcp6'):
        for line in Path('/proc/net', name).read_text(encoding='ascii').splitlines()[1:]:
            fields = line.split()
            if len(fields) > 1 and int(fields[1].rsplit(':', 1)[1], 16) == 8462:
                raise Failure('control_port')
    return {'deploymentId': plan['deploymentId'], 'entryCode': plan['entryCode'],
            'controlIpv4': control, 'controlPort': 8462, 'serverPublicKey': key,
            'endpointIpv4': plan['ipv4'], 'endpointPort': port,
            'isolationEnabled': plan['enableDefaultIsolation']}


def decode_bundle(compressed):
    try:
        if not compressed or len(compressed) > MAX_BUNDLE:
            raise ValueError()
        import io
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            raw = stream.read(MAX_EXPANDED + 1)
        if len(raw) > MAX_EXPANDED:
            raise ValueError()
        document = json.loads(raw, object_pairs_hook=unique_object)
        if set(document) != {'schema', 'files'} or document['schema'] != 1:
            raise ValueError()
        files = document['files']
        if not isinstance(files, dict) or not 8 <= len(files) <= 80:
            raise ValueError()
        decoded = {}
        for name, artifact in files.items():
            path = PurePosixPath(name)
            if str(path) != name or path.is_absolute() or '..' in path.parts or '\\' in name:
                raise ValueError()
            if not ((name.startswith('client_api/') and path.suffix in ('.py', '.sql')) or
                    (name.startswith('server_files/entry_control/') and path.suffix in ('.py', '.service')) or
                    name == GUARD_DROPIN):
                raise ValueError()
            if set(artifact) != {'sha256', 'data'}:
                raise ValueError()
            data = base64.b64decode(artifact['data'], validate=True)
            if len(data) > 2 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != artifact['sha256']:
                raise ValueError()
            decoded[name] = data
        for required in (DAEMON, SERVICE, GUARD_SERVICE, GUARD_DROPIN, 'client_api/self_hosted_local_network.py',
                         'client_api/store.py', 'client_api/crypto.py',
                         'server_files/entry_control/devour_local_networks.py',
                         'server_files/entry_control/devour_local_network_firewall.py'):
            if required not in decoded:
                raise ValueError()
        return decoded
    except (ValueError, TypeError, KeyError, OSError, EOFError):
        raise Failure('bundle') from None


def write_new(path, data, mode):
    # Every owned destination is new. Refuse links/existing files; do not
    # overwrite arbitrary server files, even if a second process races us.
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def install(plan, compressed):
    files = decode_bundle(compressed)
    server = preflight(plan, files)
    if server != plan.get('expectedServer'):
        raise Failure('binding_changed')
    # This is the first write. On any later failure the caller reports possible
    # partial changes, and there is no automatic destructive cleanup/retry.
    for directory in (LIB, ETC, STATE):
        directory.mkdir(mode=0o700)
    for name, data in sorted(files.items()):
        destination = LIB / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_new(destination, data, 0o600)
    config = {'schema': 1, 'deployment_id': server['deploymentId'], 'entry_code': server['entryCode'],
              'control_ipv4': server['controlIpv4'], 'control_port': 8462, 'interface': 'wg0',
              'server_public_key': server['serverPublicKey'], 'db_path': str(STATE / 'registry.sqlite3'),
              'state_directory': str(STATE), 'isolation_enabled': server['isolationEnabled']}
    write_new(ETC / 'config.json', (compact(config) + '\n').encode('ascii'), 0o600)
    write_new(UNIT, files[SERVICE], 0o644)
    write_new(GUARD_UNIT, files[GUARD_SERVICE], 0o644)
    WG_DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    write_new(WG_DROPIN, files[GUARD_DROPIN], 0o644)
    run(['/usr/bin/python3', '-B', str(LIB / DAEMON), '--config', str(ETC / 'config.json'), '--preflight'])
    # Install deny guards before starting any controller that can grant peers.
    # The dedicated guard unit restores this order before wg-quick on reboot.
    run(['/usr/bin/python3', '-B', str(LIB / DAEMON), '--config', str(ETC / 'config.json'), '--bootstrap-isolation'])
    run(['systemd-analyze', 'verify', str(UNIT), str(GUARD_UNIT)])
    run(['systemctl', 'daemon-reload'])
    run(['systemctl', 'enable', 'devour-self-hosted-local-network-guard.service'])
    run(['systemctl', 'enable', '--now', UNIT_NAME])
    run(['systemctl', 'is-active', '--quiet', UNIT_NAME])
    return server


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    operation = args[0] if len(args) == 2 else ''
    try:
        if operation not in ('preflight', 'install'):
            raise Failure('binding_changed')
        plan = parse_plan(args[1])
        # The same reviewed public bundle is available for both read-only
        # preflight and installation; it is never written during preflight.
        compressed = sys.stdin.buffer.read(MAX_BUNDLE + 1)
        if operation == 'preflight':
            server = preflight(plan, decode_bundle(compressed))
            reply = {'schema': 1, 'supportedPlatform': True, 'administrativeAccess': True,
                     'cleanTarget': True, 'portsAvailable': True, 'approvedBundleAvailable': True,
                     'preparedWireGuardReady': True, 'server': server}
        else:
            server = install(plan, compressed)
            reply = {'schema': 1, 'completed': True, 'server': server}
    except Failure as failure:
        reply = {'schema': 1, 'completed': False, 'prerequisite': failure.code,
                 'changed': operation == 'install'}
    except Exception:
        reply = {'schema': 1, 'completed': False, 'prerequisite': 'bundle',
                 'changed': operation == 'install'}
    print(compact(reply))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
