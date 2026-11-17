# Self-hosted installation coordinator, version 1

This internal C++ contract specifies the transaction shared by the installation
wizard and the SSH adapter. Calling it with an in-process fake performs no
networking or system configuration. The coordinator itself does not implement
SSH, run shell commands, persist keys or start tunnels; those operations belong
to the respective adapter and key-pool integration.

## Input and trust

`SelfHostedInstallRequest` is move-only because its password is `SecretBytes`.
The plan contains a canonical non-nil local server UUID, canonical IPv4 literal,
nonzero SSH port, ASCII POSIX-style login of 1–32 bytes and one to four selections.
Each selection has a distinct VMess, Trojan, VLESS Reality or Shadowsocks-2022
protocol, distinct local key UUID and distinct nonzero listening port different
from the SSH port. Existing enum values VMess=1 and Trojan=2 are preserved;
VLESS Reality=3 and Shadowsocks-2022=4 extend the internal API. Other protocols,
hostnames, IPv6, private/LAN/loopback/link-local/CGNAT/benchmark IPv4 ranges,
multicast and reserved high IPv4 addresses are rejected. Documentation IPv4
ranges are permitted for offline tests. Validation is not a reachability check
or proof of server ownership. Passwords must have 1–1024 bytes without NUL.
The optional `domain` is a DNS name of at most 253 ASCII bytes, with labels of
at most 63 bytes and no leading/trailing hyphens, trailing dot or URI syntax.
ASCII case is ignored. A domain is mandatory when VMess or Trojan is selected;
VLESS Reality and Shadowsocks-2022 can use a bare IP. The domain is a certificate
identity, never a replacement for the literal SSH or VPN endpoint. The public
`validSelfHostedInstallPlan` validates the plan independently of passwords and
host trust so that UI and remote preflight can share the same policy.
When any VMess/Trojan selection needs a certificate, port 80 is reserved for
HTTP-01 issuance and renewal: neither SSH nor any selected VPN listener may use
it. Modern-only plans have no certificate requirement and may use port 80.

A nonzero 32-byte SHA-256 SSH host-key fingerprint is mandatory before
authentication. The caller may supply explicit prior trust for that fingerprint
**bound to this IP and SSH port**, or pass `confirmHost(host, stop)` to
`runSelfHostedInstall`. When prior trust is absent, that callback receives the
nonzero fingerprint of the connection actually established and must explicitly
accept it. A rejected prompt, zero fingerprint or absent callback prevents
authentication. Explicit prior trust that mismatches never invokes the callback
and cannot be overridden by it. `validateSelfHostedInstallRequest` preserves its
legacy behavior of reporting `HostKeyRequired` when prior trust is absent;
`runSelfHostedInstall` permits that one case only with a supplied callback.
Discovery/scanning alone must never silently establish trust. No trust store is
introduced by the coordinator.

## Transaction and remote adapter obligations

`runSelfHostedInstall` consumes the request and requires exclusive access to the
catalog and a fresh remote adapter for its entire synchronous call. Qt callers
must use a worker, never the GUI thread. The sequence is:

1. Validate input, reject existing server/key IDs and insufficient key capacity.
   Clone the current catalog with its existing bounded, validating codec. Release
   the temporary plaintext codec buffer immediately after decoding.
2. `connect(IP, SSH port)` without credentials. Check the connection's host-key
   fingerprint against the trusted value, or invoke the confirmation callback
   on this same connection, before invoking authentication.
3. `authenticate(login, password)`. Release the request password as soon as the
   call returns. The adapter must not retain it or include it in logs/commands.
4. Read-only `preflight(plan)`. All five checks must be true: supported platform,
   administrative access, clean target, available ports and an approved installer
   bundle. Values default to false. The implementation must pin and verify its
   approved version/digest/provenance. This Boolean seam itself is not bundle
   verification and does not claim any Linux release is supported.
5. `install(plan)` once. Set `remoteMayHaveChanged` **before** the call. The
   adapter must restrict writes to its own installation namespace, avoid existing
   configurations and verify installed services/listeners before `completed`.
6. Validate exactly one returned link per selected protocol into the catalog
   clone. Require the planned protocol, literal IPv4, port and TCP stream. VMess
   and Trojan require TLS with the SNI matching the planned certificate domain.
   VLESS must be Reality, never silently substituted with VLESS TLS.
   Shadowsocks must use an approved 2022 AEAD method, never a legacy cipher.
   Reject malformed/missing/extra/duplicate links, DNS redirection, WebSocket and
   security downgrades. The existing strict share-link parser and catalog supply
   option, credential and typed-configuration validation; TLS trust checks are
   not bypassed.
7. Move the complete clone into the original catalog only after all checks pass.
   Success reports `Complete` and the number of newly imported keys. This means
   in-memory adoption of reported installation results, not persistence or an
   independently observed VPN connection.

All remote calls must use the **same verified connection**; no adapter operation
may reconnect implicitly. A new connection requires a new trust verification
and transaction. The adapter is trusted client code, not an authorization
boundary. It must bound its response allocations, implement a 30-second budget
per read/authentication operation and a 600-second installation budget, and
cooperate with the supplied stop token. The coordinator cannot interrupt a
blocked/uncooperative adapter or establish the truth of its preflight/health
claims. No shell commands, arbitrary installer URLs or raw remote output are
part of this API.

## Failure, cancellation and secrets

The stop token is checked before/after remote operations, after host confirmation,
during artifact import and before publication. Cancellation before publication leaves the original
catalog unchanged. Once `install` is entered, failure/cancellation/exception or
invalid output reports possible remote changes. There is no automatic retry,
cleanup, rollback or resume journal. Do not treat the lack of imported keys as
proof that the remote server is unchanged. Cancellation racing with the final
noexcept move may arrive after adoption; the completed result remains success.

`close()` runs once after every attempted connection, even when connect throws
or reports failure. It must be non-throwing and release only the adapter's
connection resources. Rejected input, pre-cancelled operations and local catalog
conflicts never contact or close a remote instance. Result diagnostics are fixed
codes, a stage, a remote-uncertainty flag and a count; they include no input,
exception text, SSH output or credentials.

Passwords, returned links and staged catalog credentials use wiping move-only
buffers. The existing VMess importer may create ordinary temporary UUID copies;
this slice does not promise complete process-memory erasure. No credential bytes
are written to disk or sent through the operator API/bot. No database/API/wire
schema change is introduced, and no operator/local route mixing is enabled.
