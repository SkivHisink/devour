"""Create the deterministic, public source bundle from the roadmap server copy.

This is an offline maintainer action. Only the explicit source allowlist is
read; configurations, credentials, peer files and server data are never inputs.
"""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

MODULES = ('__init__', 'self_hosted_local_network', 'crypto', 'local_network_registry',
           'local_network_invite', 'store', 'account_store', 'providers', 'deferred_renewal',
           'renewal_proof', 'client_capabilities', 'xray_feature', 'hy2_feature', 'openvpn_feature')
ENTRY_FILES = ('devour_self_hosted_local_network.py', 'devour_local_networks.py',
               'devour_local_network_firewall.py', 'devour-self-hosted-local-network.service',
               'devour-self-hosted-local-network-guard.service',
               'wg-quick-self-hosted-local-network-guard.conf')


def build(server_root):
    paths = [Path('client_api', name + '.py') for name in MODULES]
    paths += [path.relative_to(server_root) for path in
              sorted((server_root / 'client_api' / 'migrations').glob('[0-9][0-9][0-9]_*.sql'))]
    paths += [Path('server_files', 'entry_control', name) for name in ENTRY_FILES]
    files = {}
    for relative in paths:
        source = server_root / relative
        if source.is_symlink() or not source.is_file():
            raise ValueError('Required public bundle source is missing: ' + relative.as_posix())
        data = source.read_bytes()
        files[relative.as_posix()] = {'sha256': hashlib.sha256(data).hexdigest(),
                                     'data': base64.b64encode(data).decode('ascii')}
    raw = json.dumps({'schema': 1, 'files': files}, sort_keys=True,
                     separators=(',', ':')).encode('ascii')
    return gzip.compress(raw, compresslevel=9, mtime=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server-copy', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    server = args.server_copy.resolve()
    if server != Path('../devour-server').resolve():
        parser.error('Only the authorized roadmap server copy is an input')
    output = args.output.resolve()
    authorized = Path(__file__).resolve().parents[1]
    if authorized not in output.parents:
        parser.error('Output must stay inside the authorized client copy')
    data = build(server)
    args.output.write_bytes(data)
    print('Bundled public sources:', len(data), 'bytes; SHA256', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
