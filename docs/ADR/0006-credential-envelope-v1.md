# ADR 0006: RFC 9180 credential envelope v1

Status: accepted and implemented for the local agent open path; production
control-plane provider, LocalSystem acceptance and adapter consumption remain
pending  
Date: 2026-07-27

## Context

The manifest schema already carried a version, recipient key ID and opaque
ciphertext, and the Windows agent already owned an X25519 private key. There
was no normative encryption construction, metadata binding or interoperable
test vector. Treating an arbitrary X25519-plus-symmetric construction as
production-ready would create a new unaudited protocol and could allow
ciphertext substitution between candidates or manifest versions.

The local build also exercises OpenSSL 1.1.1 for compatibility while the
acceptance manifest requires OpenSSL 3.6.3. The contract therefore cannot
depend solely on a newer provider-specific HPKE API.

## Decision

`contracts/credential-envelope-v1.md` is the normative wire and binding
contract.

Version `1` uses RFC 9180 HPKE Base mode with
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM. The wire value is the
32-byte encapsulated public key followed by the ciphertext and its final
16-byte GCM tag. The fixed `info` value domain-separates Devour credential
envelopes.

Deterministic length-prefixed AAD authenticates:

- local-agent and envelope versions;
- profile and device IDs;
- manifest version;
- candidate ID, entry code and fault domain;
- protocol, priority and transport;
- health probe policy and signed expected exit region;
- recipient key ID.

The agent compares the canonical recipient key ID before decapsulation,
rejects malformed and all-zero X25519 results, and returns no plaintext unless
GCM authentication succeeds.

The implementation uses OpenSSL's X25519, HMAC-SHA256 and AES-GCM primitives
and implements the RFC 9180 labeled HKDF schedule directly. This compatibility
implementation is pinned to the RFC Appendix A.1 vector and an independently
produced application vector. The current vector uses local-agent protocol v5
and authenticates the signed connect grace in addition to the prior fields;
v4 ciphertext is rejected instead of relabelled because the protocol version,
connect grace, probe policy and expected exit region are authenticated.
Upgrading to a
provider-native HPKE API is allowed only if both vector sets and the exact
application contract remain unchanged.

The named-pipe server owns the complete move-only
`AgentEncryptionIdentityMaterial`, not merely its public half. Before accepting
a new stage payload it opens every candidate into move-only `SecretBytes`.
Failure of any candidate rejects the complete stage. Because no adapter exists
in the default branch, successful stage plaintext is immediately destroyed and
only the encrypted request remains in process memory. The explicit WireGuard
session later reopens only the selected durable envelope and moves its
plaintext directly into the privileged adapter activation scope.

## Sender trust

HPKE Base mode gives confidentiality to the agent recipient and binds each
ciphertext to its AAD. Anyone with the agent's public key can seal a new
envelope with matching AAD. The envelope supplies no control-plane or caller
identity of its own.
[RFC 9180, section 5.1](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1)

The client verifies the issuer's Ed25519 signature on provisioned manifests
before staging. The Windows staging RPC carries derived manifest fields and
the sealed envelopes. The agent authorizes the caller, checks the envelopes
against the staging metadata, and enforces the validity window and the
machine-scope rollback floor. Issuer authentication at this boundary depends
on the admitted client performing its signature check.

On Windows the agent checks the caller's account SID, verified image identity,
process lifetime and integrity of at least Medium. The GUI sets its process
DACL and mitigation policies before starting Qt. SYSTEM and enabled local
administrators retain full access. The GUI's account retains limited queries,
wait, termination and DACL reads. Legacy injection extension points and remote
or low-integrity image loads are disabled. Qt's dynamic code and standard
out-of-process UI Automation remain available. Legacy accessibility tools that
rely on in-process hooks can be affected.

These controls reduce the available same-user process access. Windows leaves
permissions on previously granted handles intact, including a process creator's
handle. Same-user UI automation and control over the user's environment also
remain in the trust model. A compromised admitted process can act as the local
caller. An OS failure applying a GUI protection is recorded in numeric client
diagnostics when enabled, and the GUI stays available for Stop and Quit.

## Rejected alternatives

### Ad hoc X25519 + HKDF + AEAD

Rejected because a locally designed ECIES variant would require a separate
security analysis, is prone to context/binding mistakes, and would lack the
standard RFC vectors used here.

### Plain AES key wrapping or server-held symmetric device keys

Rejected because it would add long-lived per-device symmetric secrets to the
control plane and would not use the already enrolled agent public identity.

### Encrypt only the protocol private key

Rejected because other configuration fields can be security-sensitive and
because partial encryption complicates parser and redaction boundaries.

### AES-256-GCM for version 1

Rejected for version `1` because the X25519 suite's classical security target
is 128 bits and RFC 9180 provides the exact X25519/AES-128-GCM interoperability
vector. A future suite change requires a new envelope version.

### Treat signed recipient metadata as sufficient without AEAD AAD

Rejected because the agent consumes detached ciphertext bytes. Explicit AAD
binding makes substitution fail cryptographically even if a future caller
mis-associates otherwise valid signed fields.

## Consequences

- Agent-side recipient checking and authenticated decryption are implemented
  in the local core and real cross-process server handler.
- Plaintext reaches only the selected privileged adapter activation scope. It
  does not reach route/DNS/firewall policy objects, disk, an IPC response or
  the GUI process.
- The sibling `Devour/client_api` fake provisioner still emits placeholder
  ciphertext. A real provider must implement this exact contract and pass the
  fixed cross-language vector before readiness can become true.
- The default service still advertises zero protocols. The explicit branch can
  advertise WireGuard after recovery, but is not installed and has not been
  exercised as LocalSystem.
- Durable prepared/applied/acknowledged recovery is implemented by ADR 0007.
  Its current `Applied` phase means authenticated staged state only; the future
  VPN adapter must extend that transaction boundary around real mutation,
  observation and cleanup.
- Production remains NO-GO until the control-plane producer, real adapter,
  installer/service identity and network acceptance gates pass.
