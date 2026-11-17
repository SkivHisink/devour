"""Inspect the built daemon and generated closure; never execute it."""
import argparse
from pathlib import Path
import re
import struct
import subprocess
import sys


def imports(path):
    data = path.read_bytes()
    def u16(at): return struct.unpack_from('<H', data, at)[0]
    def u32(at): return struct.unpack_from('<I', data, at)[0]
    assert data[:2] == b'MZ', 'missing PE DOS header'
    pe = u32(0x3c)
    assert data[pe:pe+4] == b'PE\0\0', 'missing PE header'
    count, optsize = u16(pe+6), u16(pe+20)
    opt = pe+24
    assert u16(opt) == 0x20b and u16(opt+68) == 3, 'daemon must be x64 console subsystem'
    sections = []
    for i in range(count):
        at = opt+optsize+40*i
        sections.append((u32(at+12), max(u32(at+8), u32(at+16)), u32(at+20)))
    def offset(rva):
        for start, size, raw in sections:
            if start <= rva < start+size:
                result = raw+rva-start
                assert result < len(data)
                return result
        raise AssertionError('import RVA outside PE sections')
    rva = u32(opt+112+8)
    if not rva: return []
    at = offset(rva)
    names = []
    for _ in range(512):
        entry = struct.unpack_from('<IIIII', data, at)
        if not any(entry): return names
        name = offset(entry[3]); end = data.index(b'\0', name, name+256)
        names.append(data[name:end].decode('ascii').lower());at += 20
    raise AssertionError('unbounded import list')


def main():
    p = argparse.ArgumentParser();p.add_argument('--build', type=Path, required=True);args = p.parse_args()
    binary = args.build/'devour-clientd.exe'
    assert binary.is_file(), 'built daemon required'
    boundary = Path(__file__).with_name('check_runtime_boundary.py')
    result = subprocess.run([sys.executable, str(boundary), '--build', str(args.build),
                             '--consumer', binary.name], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout+result.stderr
    graph = (args.build/'build.ninja').read_text(encoding='utf-8-sig')
    match = re.search(r'^build devour-clientd.exe: CXX_EXECUTABLE_LINKER[^\n]*\n(?:(?:  [^\n]*|)\n)*', graph, re.M)
    assert match and 'devour_client_daemon_core.lib' in match[0], 'real host library absent from daemon'
    assert not re.search(r'Devour[.]exe|devour_application[.]lib', match[0], re.I), 'GUI launch dependency'
    names = imports(binary)
    assert not any(re.search(r'qt6(?:gui|qml|quick|widgets)|devour', n) for n in names), names
    # Negative control is a compiled, existing GUI consumer, never run here.
    gui = args.build/'devour_key_pool_controller_tests.exe'
    if gui.exists():
        negative = subprocess.run([sys.executable, str(boundary), '--build', str(args.build),
                                   '--consumer', gui.name, '--expect-gui-rejection'], capture_output=True, text=True)
        assert negative.returncode == 0, negative.stdout+negative.stderr
        print(negative.stdout.strip())
    print(result.stdout.strip())
    print('PASS daemon console PE imports:', ', '.join(names))
    print('PASS headless static/dynamic link closure; daemon and GUI were not executed')
    return 0


if __name__ == '__main__':
    try: sys.exit(main())
    except (AssertionError, OSError, ValueError, struct.error) as e:
        print('RED:', e, file=sys.stderr);sys.exit(1)
