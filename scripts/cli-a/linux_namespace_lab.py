#!/usr/bin/env python3
"""A16 offline namespace proof. Run only in the authorized ext4 Linux copy.

The stage owner must retain one foreground WSL holder, apply the Windows CPU,
RAM, E: free-space and VHDX-growth admission before this script, and supervise
STOP/CONT of the whole stage group when /var/tmp/devour-pause exists. This
script neither starts Windows interop nor changes host/WSL settings. No network
namespace descriptor is obtained from /proc/1 after unshare.

Root BEFORE/AFTER files are raw, including diagnostic stderr and exit bytes.
Boot ID, uptime and UTC are separate sidecars, never a reason to normalize the
network files. A changed boot, failed capture or any byte difference fails.
"""
import argparse
import ctypes
import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


PAUSE = Path('/var/tmp/devour-pause')
REQUIRED = ('unshare', 'nsenter', 'setpriv', 'mount', 'chroot', 'ip', 'nft',
            'iptables-save', 'ip6tables-save', 'sysctl', 'dbus-daemon', 'stat')
SNAPSHOT_COMMANDS = {
    'addr4': ['ip', '-d', '-4', 'addr', 'show'],
    'addr6': ['ip', '-d', '-6', 'addr', 'show'],
    'route4': ['ip', '-d', '-4', 'route', 'show', 'table', 'all'],
    'route6': ['ip', '-d', '-6', 'route', 'show', 'table', 'all'],
    'rule4': ['ip', '-d', '-4', 'rule', 'show'],
    'rule6': ['ip', '-d', '-6', 'rule', 'show'],
    'nft': ['nft', 'list', 'ruleset'],
    'iptables-save': ['iptables-save'],
    'ip6tables-save': ['ip6tables-save'],
    'sysctls': ['sysctl', 'net.ipv4.ip_forward', 'net.ipv4.conf.all.forwarding',
                'net.ipv4.conf.default.forwarding', 'net.ipv4.conf.all.rp_filter',
                'net.ipv4.conf.default.rp_filter', 'net.ipv6.conf.all.forwarding',
                'net.ipv6.conf.default.forwarding', 'net.ipv6.conf.all.disable_ipv6',
                'net.ipv6.conf.default.disable_ipv6'],
}
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
       'LANG': 'C', 'LC_ALL': 'C', 'HOME': '/nonexistent', 'PYTHONDONTWRITEBYTECODE': '1'}


class Refusal(RuntimeError):
    pass


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_json(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def identity(path):
    value = os.stat(path)
    return value.st_dev, value.st_ino


def pinned_identity(fd):
    value = os.fstat(fd)
    return value.st_dev, value.st_ino


def require_distinct(root_fd, target='/proc/self/ns/net'):
    """This guard runs immediately before each namespace-sensitive mutation."""
    if identity('/proc/self/ns/net') == pinned_identity(root_fd):
        raise Refusal('initial network namespace: mutation rejected before execution')
    if identity(target) == pinned_identity(root_fd):
        raise Refusal('target is initial network namespace: mutation rejected before execution')


def require_contained(pins, target='/proc/self/ns/net'):
    """Net, mount and PID containment must all precede privileged lab work."""
    require_distinct(pins['net'], target)
    for namespace in ('mnt', 'pid'):
        if identity('/proc/self/ns/' + namespace) == pinned_identity(pins[namespace]):
            raise Refusal('initial {} namespace: mutation rejected before execution'.format(namespace))


def argument_pins(args):
    return {'net': args.root_fd, 'mnt': args.root_mount_fd, 'pid': args.root_pid_fd}


def pin_arguments(pins):
    return ['--root-fd', str(pins['net']), '--root-mount-fd', str(pins['mnt']),
            '--root-pid-fd', str(pins['pid'])]


def command(argv, *, pass_fds=(), check=True, timeout=None):
    result = subprocess.run([str(v) for v in argv], env=ENV, pass_fds=pass_fds,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check and result.returncode:
        # Only fixed harness commands run here. No environment/config is dumped.
        raise Refusal('{} failed ({}): {}'.format(argv[0], result.returncode,
                                                 result.stderr.decode('utf-8', 'replace')))
    return result


def guarded(pins, argv, target=None):
    require_contained(pins, target or '/proc/self/ns/net')
    return command(argv, pass_fds=tuple(pins.values()))


def preflight(jobs, lab=False):
    if platform.system() != 'Linux':
        raise Refusal('Linux only; no host fallback')
    if not 1 <= jobs <= 6:
        raise Refusal('jobs must be in [1,6]')
    if PAUSE.exists():
        raise Refusal('pause flag present; leave it in place and resume through the stage supervisor')
    missing = [name for name in REQUIRED if shutil.which(name, path=ENV['PATH']) is None]
    if missing:
        raise Refusal('missing Linux lab prerequisites: ' + ', '.join(missing))
    if not Path('/proc/self/ns/net').exists() or not Path('/proc/sys/kernel/random/boot_id').is_file():
        raise Refusal('proc namespace/boot provenance unavailable')
    if lab and os.geteuid() != 0:
        raise Refusal('namespace provisioning requires authorized lab root; no sudo fallback')
    return {'schema': 'devour.cli-a16.linux-preflight.v1', 'utc': utc(), 'jobs': jobs,
            'linux': platform.release(), 'lab_root_required': lab, 'pause_absent': True,
            'prerequisites': list(REQUIRED), 'heavy_host_admission':
            'REQUIRED externally: 10s CPU <=40%, free RAM >=27GB; E: >=90000000000 bytes; '
            'record E free and VHDX length at every stage boundary; keep growth small; never use C:',
            'pause_protocol': 'stage supervisor STOP/CONT entire group; never remove flag',
            'foreground_wsl_holder': 'REQUIRED externally for the complete BEFORE/AFTER segment'}


def root_snapshot(dest, root_fd):
    if identity('/proc/self/ns/net') != pinned_identity(root_fd):
        raise Refusal('root snapshot caller no longer holds the original namespace')
    dest.mkdir(mode=0o700)
    # Sidecars are deliberately outside the byte-comparison directory.
    Path(str(dest) + '.boot_id').write_bytes(Path('/proc/sys/kernel/random/boot_id').read_bytes())
    Path(str(dest) + '.uptime').write_bytes(Path('/proc/uptime').read_bytes())
    Path(str(dest) + '.utc').write_text(utc() + '\n', encoding='ascii')
    for name, argv in SNAPSHOT_COMMANDS.items():
        result = command(argv, check=False)
        (dest / (name + '.stdout')).write_bytes(result.stdout)
        (dest / (name + '.stderr')).write_bytes(result.stderr)
        (dest / (name + '.exit')).write_bytes((str(result.returncode) + '\n').encode('ascii'))
    (dest / 'resolv.conf').write_bytes(Path('/etc/resolv.conf').read_bytes())
    resolver = Path('/etc/resolv.conf')
    (dest / 'resolv.conf.link').write_bytes((os.readlink(resolver) + '\n').encode() if resolver.is_symlink() else b'')
    (dest / 'netns.txt').write_bytes((os.readlink('/proc/self/ns/net') + '\n').encode('ascii'))


def compare_snapshots(before, after):
    def files(directory):
        if directory.is_symlink() or not directory.is_dir():
            raise Refusal('snapshot directory absent or symlink')
        result = {}
        for entry in directory.iterdir():
            if entry.is_symlink() or not entry.is_file():
                raise Refusal('nonregular raw snapshot entry')
            result[entry.name] = entry.read_bytes()
        return result
    a, b = files(before), files(after)
    expected_files = {name + suffix for name in SNAPSHOT_COMMANDS for suffix in ('.stdout', '.stderr', '.exit')}
    expected_files.update(('resolv.conf', 'resolv.conf.link', 'netns.txt'))
    exact_inventory = set(a) == expected_files and set(b) == expected_files
    differences = sorted(name for name in a.keys() | b.keys() if a.get(name) != b.get(name))
    boot_a = Path(str(before) + '.boot_id').read_bytes()
    boot_b = Path(str(after) + '.boot_id').read_bytes()
    exits = {name: {'before': a.get(name, b'').decode('ascii'),
                    'after': b.get(name, b'').decode('ascii')}
             for name in a.keys() | b.keys() if name.endswith('.exit')}
    captures_ok = len(exits) == len(SNAPSHOT_COMMANDS) and all(
        row == {'before': '0\n', 'after': '0\n'} for row in exits.values())
    same_boot = bool(boot_a) and boot_a == boot_b
    return {'schema': 'devour.cli-a16.root-network-raw-byte-verification.v1',
            'utc': utc(), 'verdict': 'PASS' if exact_inventory and not differences and same_boot and captures_ok else 'FAIL',
            'boot_id_equal': same_boot, 'boot_id_before': boot_a.decode('ascii'),
            'boot_id_after': boot_b.decode('ascii'), 'before_uptime': Path(str(before) + '.uptime').read_text(),
            'after_uptime': Path(str(after) + '.uptime').read_text(),
            'different_files': differences, 'raw_files': len(a), 'capture_exits': exits,
            'exact_raw_file_inventory': exact_inventory, 'expected_raw_files': len(expected_files),
            'all_capture_exits_zero': captures_ok, 'normalization': False, 'excluded_network_fields': [],
            'sha256': {name: {'before': hashlib.sha256(a[name]).hexdigest() if name in a else None,
                             'after': hashlib.sha256(b[name]).hexdigest() if name in b else None}
                       for name in sorted(a.keys() | b.keys())}}


def safe_evidence(value, parent_value=None):
    if value and parent_value:
        raise Refusal('--evidence and --evidence-parent are mutually exclusive')
    if parent_value:
        parent = Path(parent_value)
        if not parent.is_absolute():
            raise Refusal('evidence parent path must be absolute')
        for component in (parent,) + tuple(parent.parents):
            if component.is_symlink():
                raise Refusal('evidence parent path contains symlink')
        if parent.exists() and not parent.is_dir():
            raise Refusal('evidence parent is not a directory')
        if not parent.exists() and not parent.parent.is_dir():
            raise Refusal('evidence parent must have an existing containing directory')
        filesystem_parent = parent if parent.exists() else parent.parent
        filesystem = command(['stat', '-f', '-c', '%T', filesystem_parent]).stdout.strip()
        if filesystem not in (b'ext2/ext3', b'ext4'):
            raise Refusal('lab evidence must be on Linux ext4, found ' + filesystem.decode('ascii', 'replace'))
        parent.mkdir(mode=0o700, exist_ok=True)
        # Each CTest invocation adds one new directory. There is deliberately no
        # mutable latest symlink/receipt, cleanup or replacement of an older run.
        return Path(tempfile.mkdtemp(prefix='run-', dir=parent))
    if value:
        path = Path(value)
        if not path.is_absolute():
            raise Refusal('evidence path must be absolute')
        for component in (path,) + tuple(path.parents):
            if component.is_symlink():
                raise Refusal('evidence path contains symlink')
        if path.exists() or not path.parent.is_dir():
            raise Refusal('evidence destination must be new with an existing parent')
        parent = path.parent
    else:
        parent = Path('/var/tmp')
        path = None
    filesystem = command(['stat', '-f', '-c', '%T', parent]).stdout.strip()
    if filesystem not in (b'ext2/ext3', b'ext4'):
        raise Refusal('lab evidence must be on Linux ext4, found ' + filesystem.decode('ascii', 'replace'))
    if path is None:
        return Path(tempfile.mkdtemp(prefix='devour-cli-a16-', dir=parent))
    path.mkdir(mode=0o700)
    return path


def deny_initial_namespace(root_fd, evidence):
    marker = evidence / 'FORBIDDEN-root-mutation-executed'
    rejected = False
    try:
        require_distinct(root_fd)
        # This callback must remain unreachable. Its file is a safe mutation
        # witness; no deliberate host network mutation is attempted.
        marker.write_text('guard bypassed\n', encoding='ascii')
    except Refusal:
        rejected = True
    result = {'initial_namespace_rejected_before_callback': rejected,
              'forbidden_callback_executed': marker.exists()}
    write_json(evidence / 'initial-namespace-negative.json', result)
    if not rejected or marker.exists():
        raise Refusal('initial namespace negative control failed')


def run_lab(args):
    if not args.offline:
        raise Refusal('--offline is mandatory; uplink mode does not exist')
    admission = preflight(args.jobs, lab=True)
    pins = {}
    child = None
    evidence = None
    before_taken = False
    rc = 1
    failure = None
    previous_signals = {}
    def interrupted(signum, frame):
        raise Refusal('stage interrupted by signal {}; capturing root AFTER'.format(signum))
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        previous_signals[signum] = signal.signal(signum, interrupted)
    try:
        for namespace in ('net', 'mnt', 'pid'):
            pins[namespace] = os.open('/proc/self/ns/' + namespace, os.O_RDONLY)
        root_fd = pins['net']
        if identity('/proc/1/ns/net') != pinned_identity(root_fd):
            raise Refusal('start outside distro root netns; refusing ambiguous root provenance')
        evidence = safe_evidence(args.evidence, args.evidence_parent)
        print('A16_NAMESPACE_EVIDENCE=' + str(evidence), flush=True)
        write_json(evidence / 'preflight.json', admission)
        write_json(evidence / 'original-namespace.json', {'utc': utc(), 'fd': root_fd,
                   'device_inode': list(pinned_identity(root_fd)), 'identity': os.readlink('/proc/self/ns/net'),
                   'namespaces': {name: {'fd': fd, 'device_inode': list(pinned_identity(fd)),
                                        'identity': os.readlink('/proc/self/ns/' + name)}
                                  for name, fd in pins.items()},
                   'pinned_before_unshare': True})
        root_snapshot(evidence / 'root-before', root_fd)
        before_taken = True
        if any((evidence / 'root-before' / (name + '.exit')).read_bytes() != b'0\n'
               for name in SNAPSHOT_COMMANDS):
            raise Refusal('root BEFORE capture failed; refusing namespace setup')
        deny_initial_namespace(root_fd, evidence)
        argv = ['unshare', '--net', '--mount', '--pid', '--ipc', '--uts', '--fork', '--kill-child',
                '--mount-proc', '--propagation', 'private', sys.executable, '-B', __file__,
                '_outer'] + pin_arguments(pins) + ['--evidence', str(evidence)]
        with (evidence / 'lab.stdout').open('xb') as out, (evidence / 'lab.stderr').open('xb') as err:
            child = subprocess.Popen(argv, env=ENV, pass_fds=tuple(pins.values()), stdout=out, stderr=err)
            # The authorized outer stage supervisor owns whole-group STOP/CONT.
            # Keeping the inherited process group is essential for that contract.
            rc = child.wait()
    except (Refusal, OSError, subprocess.SubprocessError) as error:
        failure = str(error)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()  # unshare --kill-child kills its PID namespace.
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if before_taken:
            root_snapshot(evidence / 'root-after', root_fd)
            receipt = compare_snapshots(evidence / 'root-before', evidence / 'root-after')
            receipt['lab_exit'] = rc
            receipt['evidence'] = str(evidence)
            receipt['failure'] = failure
            if rc or failure:
                receipt['verdict'] = 'FAIL'
            write_json(evidence / 'namespace-boundary.json', receipt)
            print(json.dumps(receipt, sort_keys=True))
        for fd in pins.values():
            os.close(fd)
        for signum, handler in previous_signals.items():
            signal.signal(signum, handler)
    if failure:
        raise Refusal(failure)
    return 0 if before_taken and receipt['verdict'] == 'PASS' else 1


def private_root(pins, evidence):
    require_contained(pins)
    root = evidence / 'sandbox'
    root.mkdir()
    guarded(pins, ['mount', '--make-rprivate', '/'])
    guarded(pins, ['mount', '-t', 'tmpfs', '-o', 'mode=0755,nosuid,nodev', 'tmpfs', root])
    for name in ('usr', 'etc', 'run', 'tmp', 'proc', 'dev', 'opt', 'evidence'):
        (root / name).mkdir()
        os.chmod(root / name, 0o755)  # The stage may intentionally inherit umask 077.
    for name in ('usr', 'bin', 'sbin', 'lib', 'lib64'):
        source = Path('/') / name
        target = root / name
        if source.is_symlink():
            target.symlink_to(os.readlink(source))
        elif source.is_dir():
            target.mkdir(exist_ok=True)
            os.chmod(target, 0o755)
            guarded(pins, ['mount', '--bind', source, target])
            guarded(pins, ['mount', '-o', 'remount,bind,ro,nosuid,nodev', target])
    guarded(pins, ['mount', '-t', 'proc', '-o', 'nosuid,nodev,noexec,hidepid=2', 'proc', root / 'proc'])
    for name in ('null', 'zero', 'random', 'urandom'):
        (root / 'dev' / name).touch()
        guarded(pins, ['mount', '--bind', '/dev/' + name, root / 'dev' / name])
    (root / 'dev/fd').symlink_to('/proc/self/fd')
    (root / 'etc/resolv.conf').write_bytes(b'nameserver 10.231.16.2\noptions attempts:1 timeout:1\n')
    (root / 'etc/hosts').write_bytes(b'127.0.0.1 localhost\n::1 localhost\n10.231.16.2 fixture.invalid\n')
    (root / 'etc/nsswitch.conf').write_bytes(b'hosts: files dns\n')
    (root / 'etc/passwd').write_bytes(b'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n')
    (root / 'etc/group').write_bytes(b'nogroup:x:65534:\n')
    if Path('/etc/ld.so.cache').is_file():
        shutil.copyfile('/etc/ld.so.cache', root / 'etc/ld.so.cache')
    shutil.copyfile(__file__, root / 'opt/linux_namespace_lab.py')
    os.chmod(root / 'opt/linux_namespace_lab.py', 0o644)
    lab_output = evidence / 'lab'
    lab_output.mkdir(mode=0o700)
    os.chown(lab_output, 65534, 65534)
    guarded(pins, ['mount', '--bind', lab_output, root / 'evidence'])
    (root / 'run/dbus').mkdir()
    os.chmod(root / 'run/dbus', 0o755)
    os.chown(root / 'run/dbus', 65534, 65534)
    os.chmod(root / 'tmp', 0o1777)
    (root / 'etc/dbus-lab.conf').write_text('''<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen>
<auth>EXTERNAL</auth><policy context="default"><allow user="*"/>
<allow send_destination="org.freedesktop.DBus"/><allow receive_sender="org.freedesktop.DBus"/>
</policy></busconfig>
''', encoding='ascii')
    for entry in (root / 'etc').iterdir():
        os.chmod(entry, 0o644)  # Fixed synthetic public fixture/config bytes only.
    return root


def sandbox_command(root, mode, pins=None):
    argv = ['chroot', str(root), '/usr/bin/setpriv', '--reuid=65534', '--regid=65534',
            '--clear-groups', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
            '--no-new-privs', '/usr/bin/python3', '-B', '/opt/linux_namespace_lab.py', mode]
    if pins is not None:
        argv += pin_arguments(pins)
    return argv


def inner_command(pid, argv):
    return ['nsenter', '--net=/proc/{}/ns/net'.format(pid), '--'] + argv


def outer(args):
    pins = argument_pins(args)
    root_fd = pins['net']
    require_contained(pins)
    if os.getpid() != 1:
        raise Refusal('outer lab must be PID namespace init')
    evidence = Path(args.evidence)
    write_json(evidence / 'outer-namespace.json', {'utc': utc(), 'pid': os.getpid(),
               'root_device_inode': list(pinned_identity(root_fd)),
               'outer_device_inode': list(identity('/proc/self/ns/net')),
               'private_mount_namespace': os.readlink('/proc/self/ns/mnt'),
               'private_pid_namespace': os.readlink('/proc/self/ns/pid'),
               'original_namespaces': {name: list(pinned_identity(fd)) for name, fd in pins.items()},
               'outer_namespaces': {name: list(identity('/proc/self/ns/' + name)) for name in pins},
               'all_three_namespaces_distinct_from_original': True,
               'offline': True, 'uplink': False})
    root = private_root(pins, evidence)
    holders = []
    bus = None
    fixture_process = None
    try:
        for _ in range(2):
            require_contained(pins)
            proc = subprocess.Popen(['unshare', '--net', sys.executable, '-B', __file__, '_hold'], env=ENV)
            holders.append(proc)
            for attempt in range(100):
                if proc.poll() is not None:
                    raise Refusal('inner namespace holder exited')
                if identity('/proc/{}/ns/net'.format(proc.pid)) != identity('/proc/self/ns/net'):
                    break
                time.sleep(0.01)
            else:
                raise Refusal('inner namespace creation timed out')
        dut, fixture = [proc.pid for proc in holders]
        guarded(pins, ['ip', 'link', 'add', 'rba16dut', 'type', 'veth', 'peer', 'name', 'rba16fix'])
        for pid, name, address in ((dut, 'rba16dut', '10.231.16.1/30'),
                                   (fixture, 'rba16fix', '10.231.16.2/30')):
            target = '/proc/{}/ns/net'.format(pid)
            guarded(pins, ['ip', 'link', 'set', name, 'netns', str(pid)], target)
            guarded(pins, inner_command(pid, ['ip', 'link', 'set', 'lo', 'up']), target)
            guarded(pins, inner_command(pid, ['ip', 'addr', 'add', address, 'dev', name]), target)
            guarded(pins, inner_command(pid, ['ip', 'link', 'set', name, 'up']), target)
            guarded(pins, inner_command(pid, ['sysctl', '-w', 'net.ipv4.ip_forward=0']), target)
        guarded(pins, ['sysctl', '-w', 'net.ipv4.ip_forward=0'])
        guarded(pins, ['sysctl', '-w', 'net.ipv6.conf.all.forwarding=0'])
        guarded(pins, ['nft', 'add', 'table', 'inet', 'devour_a16_offline'])
        for tag, pid in (('dut', dut), ('fixture', fixture), ('outer', None)):
            argv = ['ip', '-j', 'route', 'show', 'table', 'all']
            routes = command(inner_command(pid, argv) if pid else argv).stdout
            if any(row.get('dst') == 'default' for row in json.loads(routes)):
                raise Refusal('offline namespace has a default route')
            (evidence / (tag + '-routes.json')).write_bytes(routes)
        # The fixture is a second isolated peer; no external endpoint is used.
        fixture_check = command(inner_command(fixture, ['ip', '-j', 'addr', 'show']))
        (evidence / 'fixture-addresses.json').write_bytes(fixture_check.stdout)
        require_contained(pins, '/proc/{}/ns/net'.format(fixture))
        fixture_log = (evidence / 'offline-fixture.log').open('xb')
        fixture_process = subprocess.Popen(inner_command(fixture, sandbox_command(root, '_fixture')),
                                           env=ENV, stdout=fixture_log, stderr=subprocess.STDOUT)
        fixture_log.close()
        for attempt in range(100):
            if fixture_process.poll() is not None:
                raise Refusal('offline fixture peer exited before DUT request')
            if (evidence / 'lab/fixture-ready.json').is_file():
                break
            time.sleep(0.01)
        else:
            raise Refusal('offline fixture peer readiness timed out')
        bus_argv = ['chroot', str(root), '/usr/bin/setpriv', '--reuid=65534', '--regid=65534',
                    '--clear-groups', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
                    '--no-new-privs', '/usr/bin/dbus-daemon', '--nofork', '--config-file=/etc/dbus-lab.conf']
        require_contained(pins)
        with (evidence / 'private-bus.log').open('xb') as log:
            bus = subprocess.Popen(bus_argv, env=ENV, stdout=log, stderr=subprocess.STDOUT)
            for attempt in range(100):
                if bus.poll() is not None:
                    raise Refusal('private D-Bus exited')
                if (root / 'run/dbus/system_bus_socket').exists():
                    break
                time.sleep(0.01)
            else:
                raise Refusal('private D-Bus readiness timed out')
            require_contained(pins, '/proc/{}/ns/net'.format(dut))
            result = command(inner_command(dut, sandbox_command(root, '_payload', pins)),
                             pass_fds=tuple(pins.values()), check=False)
            (evidence / 'payload.stdout').write_bytes(result.stdout)
            (evidence / 'payload.stderr').write_bytes(result.stderr)
            if result.returncode:
                raise Refusal('unprivileged payload failed; inspect payload.stderr')
        if fixture_process.wait(timeout=5) != 0:
            raise Refusal('offline fixture peer failed')
        write_json(evidence / 'lab-setup.json', {'verdict': 'PASS', 'offline': True,
                   'inner_dut_netns': os.readlink('/proc/{}/ns/net'.format(dut)),
                   'inner_fixture_netns': os.readlink('/proc/{}/ns/net'.format(fixture)),
                   'private_bus': True, 'no_default_route': True, 'no_uplink': True,
                   'capability_drop': 'all sets empty; no_new_privs=1',
                   'root_namespace_fd_retained_for_negative_setns': True,
                   'root_mount_pid_fds_retained_for_negative_setns': True})
        return 0
    finally:
        for proc in ([bus] if bus else []) + ([fixture_process] if fixture_process else []) + holders:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def payload(args):
    """Runs as nobody in DUT netns, private chroot and private PID/mount ns."""
    pins = argument_pins(args)
    root_fd = pins['net']
    require_contained(pins)
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    for name in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
        if int(status[name].strip(), 16):
            raise Refusal(name + ' was not dropped')
    if status['NoNewPrivs'].strip() != '1' or os.getuid() != 65534:
        raise Refusal('unprivileged no_new_privs identity missing')
    before = {name: identity('/proc/self/ns/' + name) for name in pins}
    libc = ctypes.CDLL(None, use_errno=True)
    libc.setns.argtypes = (ctypes.c_int, ctypes.c_int)
    libc.setns.restype = ctypes.c_int
    setns_errors = {}
    for name, namespace_type in (('net', 0x40000000), ('mnt', 0x00020000), ('pid', 0x20000000)):
        ctypes.set_errno(0)
        result = libc.setns(pins[name], namespace_type)
        setns_errors[name] = ctypes.get_errno()
        if result != -1 or setns_errors[name] != errno.EPERM:
            raise Refusal('root {} setns escape was not rejected with EPERM'.format(name))
        if any(identity('/proc/self/ns/' + item) != original for item, original in before.items()):
            raise Refusal('namespace identity changed during negative setns control')
    net_mutation = command(['ip', 'link', 'add', 'rba16-denied', 'type', 'dummy'], check=False)
    if net_mutation.returncode == 0:
        raise Refusal('unprivileged network mutation unexpectedly succeeded')
    resolver = Path('/etc/resolv.conf').read_bytes()
    if resolver != b'nameserver 10.231.16.2\noptions attempts:1 timeout:1\n':
        raise Refusal('resolver did not remain private fixture-only bytes')
    try:
        with Path('/proc/sys/net/ipv4/ip_forward').open('w') as stream:
            stream.write('1\n')
    except OSError as error:
        if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
    else:
        raise Refusal('unprivileged sysctl mutation unexpectedly succeeded')
    # A real EXTERNAL-auth handshake proves a reachable private system bus.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect('/run/dbus/system_bus_socket')
        uid_hex = str(os.getuid()).encode('ascii').hex().encode('ascii')
        client.sendall(b'\x00AUTH EXTERNAL ' + uid_hex + b'\r\n')
        reply = client.recv(256)
        if not reply.startswith(b'OK '):
            raise Refusal('private system bus authentication failed')
        client.sendall(b'BEGIN\r\n')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.sendto(b'devour-a16-contained-peer', ('10.231.16.2', 32116))
        reply, peer = client.recvfrom(256)
        if reply != b'devour-a16-offline-reply' or peer != ('10.231.16.2', 32116):
            raise Refusal('isolated DUT/fixture peer exchange failed')
    # Guard target identity independently of the caller: trying the retained
    # original FD as a mutation target must reject before the callback.
    wrong_target_rejected = False
    try:
        require_distinct(root_fd, '/proc/self/fd/{}'.format(root_fd))
    except Refusal:
        wrong_target_rejected = True
    if not wrong_target_rejected:
        raise Refusal('original namespace target guard accepted escape')
    write_json('/evidence/unprivileged-controls.json', {'verdict': 'PASS', 'uid': os.getuid(),
               'all_capability_sets_zero': True, 'no_new_privs': True,
               'setns_original_fd_errno': setns_errors['net'], 'setns_original_fd_rejected': True,
               'setns_original_namespaces_errno': setns_errors, 'all_three_original_setns_rejected': True,
               'namespace_identity_unchanged': True, 'wrong_target_guard_rejected': True,
               'direct_network_mutation_rejected': True, 'direct_sysctl_mutation_rejected': True,
               'private_resolver': True, 'private_system_bus_authentication': True,
               'isolated_dut_fixture_udp_exchange': True,
               'filesystem': 'private tmpfs chroot; system binaries bound read-only; no host home/state'})
    return 0


def fixture_peer():
    """One fixed, one-shot offline fixture exchange; no external service."""
    if os.getuid() != 65534:
        raise Refusal('fixture peer must be unprivileged')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(('10.231.16.2', 32116))
        peer.settimeout(15)
        write_json('/evidence/fixture-ready.json', {'offline': True, 'uid': os.getuid(),
                   'endpoint': '10.231.16.2:32116', 'one_request_only': True})
        request, client = peer.recvfrom(256)
        if request != b'devour-a16-contained-peer' or client[0] != '10.231.16.1':
            raise Refusal('unexpected offline fixture request')
        peer.sendto(b'devour-a16-offline-reply', client)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    pre = sub.add_parser('preflight')
    pre.add_argument('--jobs', type=int, default=1)
    pre.add_argument('--offline', action='store_true')
    pre.add_argument('--lab', action='store_true')
    run = sub.add_parser('run')
    run.add_argument('--offline', action='store_true')
    run.add_argument('--jobs', type=int, default=1)
    run.add_argument('--suite', choices=['namespace-boundary'], default='namespace-boundary')
    evidence_group = run.add_mutually_exclusive_group()
    evidence_group.add_argument('--evidence')
    evidence_group.add_argument('--evidence-parent')
    child = sub.add_parser('_outer')
    child.add_argument('--root-fd', type=int, required=True)
    child.add_argument('--root-mount-fd', type=int, required=True)
    child.add_argument('--root-pid-fd', type=int, required=True)
    child.add_argument('--evidence', required=True)
    test = sub.add_parser('_payload')
    test.add_argument('--root-fd', type=int, required=True)
    test.add_argument('--root-mount-fd', type=int, required=True)
    test.add_argument('--root-pid-fd', type=int, required=True)
    sub.add_parser('_hold')
    sub.add_parser('_fixture')
    args = parser.parse_args()
    if args.mode == 'preflight':
        print(json.dumps(preflight(args.jobs, args.lab), sort_keys=True))
        return 0
    if args.mode == 'run':
        return run_lab(args)
    if args.mode == '_outer':
        return outer(args)
    if args.mode == '_payload':
        return payload(args)
    if args.mode == '_hold':
        signal.pause()
        return 0
    if args.mode == '_fixture':
        return fixture_peer()
    raise Refusal('unknown mode')


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (Refusal, OSError, subprocess.SubprocessError) as error:
        print('REFUSED: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
