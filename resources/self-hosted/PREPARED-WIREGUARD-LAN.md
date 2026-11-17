# Prepared WireGuard local networks

The app has two independent installer operations. The default operation keeps
the existing fresh Debian/Ubuntu Xray installation. The additional operation
enables LAN control on an existing Linux `wg0` entry. It does not create WG
peers, convert Xray keys, install packages or download dependencies.

Prepare at least two distinct device configurations beforehand. `wg0` must have
exactly one RFC1918 IPv4 address and each peer exactly one unique RFC1918 `/32`.
The first supported server has no `awg0`. Python 3.9+, its existing
`cryptography` module, `ip`, `wg`, `iptables`, `ip6tables`, `ipset`, `flock`,
`systemctl`, `systemd-analyze` and `/usr/bin/timeout` must already work. The SSH
target is a numeric public IPv4 address and root access is required. TCP 8462
must be free. No private server key or peer configuration is read.

Before sending the SSH password, the app asks the user to compare the same
connection's SHA-256 host fingerprint with an independently trusted source.
The first remote operation then checks prerequisites without filesystem,
firewall, service or peer changes. Missing prerequisites produce fixed,
translated explanations. Existing dedicated installation paths are rejected;
this is a first installation operation, not an updater or cleanup tool.

The app ships a deterministic offline public source bundle. Rebuild it after
changes to its explicit server source allowlist:

```powershell
python -B scripts/build_self_hosted_lan_bundle.py --server-copy ../devour-server --output resources/self-hosted/local-network-bundle.json.gz
python -B tests/scripts/test_prepared_wireguard_lan_installer.py
```

The bundle is sent as bounded SSH standard input. It contains project Python,
SQL migrations, the dedicated daemon service, deny guard and WG service
drop-in. The installer verifies every file's digest, path and size before its
first write. Deployment uses new, exclusively created root-owned paths:

- `/usr/local/lib/devour-self-hosted-local-network/` for bundled sources;
- `/etc/devour-self-hosted-local-network/config.json` for public configuration;
- `/var/lib/devour-self-hosted-local-network/` for the daemon's persistent state;
- `/etc/systemd/system/devour-self-hosted-local-network.service` and the
  dedicated guard service;
- `/etc/systemd/system/wg-quick@wg0.service.d/devour-self-hosted-local-network.conf`.

The installation is bound to a fresh deployment UUID and entry `own`, the
preflight's exact `wg0` public key and tunnel control IPv4, the fixed port 8462,
and the observed public endpoint/listen port. They are rechecked before writes
and must match the successful installation reply. A changed binding aborts.
After writes begin, cancellation, SSH loss and errors always report that
remote changes may remain. There is no automatic retry or destructive rollback.

On success the app displays a copyable **public server descriptor**. Copy it
to Saved keys with each device's independently prepared WG configuration.
Reusing one peer configuration across devices is unsupported. The descriptor
contains neither VPN private material nor DPoP keys or session credentials.

Default peer isolation is an additional checkbox and is **off by default**.
Without it, current peer-to-peer access stays open; the UI says this explicitly.
Turning it on changes access for every WG peer. It requires a supported
prepared boot/restore contract before any installer write. The administrator
must also provide both `iptables-restore` and `ip6tables-restore` executables;
their presence is checked without running them. The administrator
must inventory every loader, timer, cron job, provider hook and manual restore
procedure; a single verified systemd unit cannot prove others absent.

The supported contract is a root-owned, mode-0600 regular file
`/etc/devour-self-hosted-local-network-prepared.json`:

```json
{"schema":1,"wireguard_unit":"wg-quick@wg0.service","firewall_loader_unit":"prepared-firewall.service","all_firewall_loaders_managed":true}
```

The named loader must be a root-owned systemd unit with exactly one direct
`ExecStart` command; shell launchers, extra commands, ignored failures and
text merely containing the expected command are rejected. Its canonical argv
must be exactly:

```text
/usr/bin/python3 -B /usr/local/lib/devour-self-hosted-local-network/server_files/entry_control/devour_self_hosted_local_network.py --config /etc/devour-self-hosted-local-network/config.json --restore-ipv4 /etc/devour-self-hosted-local-network-restore/ipv4.rules --restore-ipv6 /etc/devour-self-hosted-local-network-restore/ipv6.rules --apply
```

Both rule files must already be regular root-owned private files (mode 0600 or
0400), each at most 8 MiB, with strict UTF-8 contents. Symlinks, nonregular
files, missing inputs and group/world permissions are rejected before writes.
The read-only preflight receives the same reviewed public bundle on SSH stdin,
loads its pure `guarded_restore` validator in memory and checks both complete
`iptables-save`/`ip6tables-save` documents with a filter table. It does not need
the daemon deployed yet and creates no temporary source files. Installation
repeats this validation before its first write.

The loader must preserve the administrator's ordinary routing
and entry access policies. Prepare and dry-run them using the daemon's restore
CLI without `--apply` before starting this installer. These are administrator
preparation steps, not commands executed in the roadmap workspace.

The WG unit must likewise expose the direct canonical command
`/usr/bin/wg-quick up wg0`. The installer writes the dedicated guard and WG
drop-in, validates units, bootstraps the deny guard, reloads systemd and enables
the daemon. The guard runs before WG startup on reboot. The managed restore
wrapper restores deny guards before peer grants can return. Raw/custom firewall
replacement outside this explicit contract is unsupported and must be removed
or adapted by the administrator.

Supervisor acceptance belongs on a disposable prepared server with two
disposable devices: install with explicit isolation; import each unique peer;
create/join; verify exact `/32` routes in full and LAN modes; verify leave,
kick, expiry, restart and managed restore remove access; verify Internet and
entry access; and verify subscription/operator source separation. No such
deployment or actual SSH/VPN/service operation is performed by offline tests.
