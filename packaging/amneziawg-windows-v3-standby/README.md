# RAWG0006 neutral helper source record

`physical-underlay-only.patch` records only the source delta from the accepted
RAWG0005 vendored Windows tree (948 files, SHA-256
`c09355b218dc8dfb1cd2672e670330b171fad6e5134237eb9c8fcc43697c2182`). Applying
the patch produces the RAWG0006 tree (950 files, SHA-256
`49aca91c2f580b9275479457f41d9eed43d321209bdd595f43fcbc863e419679`). The tree
digest algorithm is documented in `scripts/build-windows-engines-from-source.ps1`.
The prior dependency overlay in `packaging/amneziawg-windows-v3-security` stays
unchanged.

The authenticated agent-managed neutral helper (TableOff, no interface addresses,
no DNS) selects an operational, connected hardware default-route interface. It
rejects filter, paused and disconnected interfaces and blackholes when no verified
physical underlay is available. Other modes keep their existing route choice.
The selection helper uses a 64-bit sum to avoid metric overflow. Its named-file
Go tests cover physical route selection, no virtual fallback, the legacy virtual
default, and metric overflow without invoking native networking APIs.

The first owner diagnostic bundle is built by the explicit `-OwnerSingleBuild`
option of `scripts/build-windows-engines-from-source.ps1`, with one stripped
`tunnel.dll` build, an existing Go cache, Idle priority, `-p=1` and `GOMAXPROCS=1`.
Its signature is
`VENDORED_SOURCE_TREE_AND_TOOLCHAIN_DIGEST_PINNED_SINGLE_OWNER_BUILD`;
reproducibility and the unstripped openpgp symbol audit are
`NOT_EXECUTED_OWNER_CPU_LIMIT`. The manifest reports `goOpenPgpLinked: null`.
The output digest is recorded from this build and pinned before CMake acceptance.
CMake requires its explicit owner option for this signature.

The normal script path retains two independent clean-cache builds, byte identity,
the pinned output digest, and the unstripped symbol-audit twin. The owner bundle
is diagnostic build evidence; it does not establish live protocol acceptance.
