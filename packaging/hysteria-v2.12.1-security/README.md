# Hysteria v2.12.1 dependency security overlays

The upstream application source remains `app/v2.12.1`, commit
`14e9fff1d972ab0187ac7fcf75b9514dc8664065`. These overlays change dependency
manifests and checksums, not Hysteria application code or transport policy.

## Windows RHY20004 (current)

The Windows patch below is already applied in the vendored source tree
`third_party/hysteria` (plus `go work vendor`). The patch file stays here as
the review record; RHY20004 bundles carry only `hysteria.exe`, its manifest
and `hysteria-license.md`. Build offline, without Docker or downloads:

```powershell
./scripts/build-windows-engines-from-source.ps1 -Engine hysteria `
    -OutputDirectory <scratch>
```

| Material | Bytes | SHA-256 |
| --- | ---: | --- |
| `third_party/hysteria` tree digest (3284 files) | | `084338daf984b2053f5708d72db63296f6f6e9b5e2053ac233d2685de2dcdc59` |
| Windows `hysteria.exe` (RHY20004) | 23782912 | `edd6c64357ab641722053c6f31b80228197a3866c29045b14716593aee661bda` |

All eight module/workspace files in the vendored tree, including the
unpatched upstream `go.work.sum`, equal the reviewed pins below; the build
script refuses any other bytes. The section below records the superseded
RHY20003 Docker build.

## Windows RHY20003 (superseded)

`compress-v1.18.7-crypto-v0.56.0.patch` is applied directly to the exact upstream
archive; do not apply `compress-v1.18.7.patch` first.

- `github.com/klauspost/compress` remains at `v1.18.7`.
- `golang.org/x/crypto` advances from `v0.54.0` to `v0.56.0`.
- The required module graph advances `x/text` to `v0.41.0`, `x/mod` to
  `v0.38.0`, and `x/tools` to `v0.48.0`. These are dependency requirements,
  not a general upgrade to arbitrary latest versions.
- The workspace and its three modules declare Go `1.26.0`, as required by
  `x/crypto v0.56.0`; stale `toolchain go1.25.1` directives are removed.
- Builds still use the existing digest-pinned Go `1.26.6` Linux/amd64 image,
  `GOTOOLCHAIN=local`, `CGO_ENABLED=0`, and Windows/amd64 cross-compilation.

The Go vulnerability database identifies the fixes as `v0.55.0` for
[GO-2026-6303](https://pkg.go.dev/vuln/GO-2026-6303), and `v0.56.0` for
[GO-2026-6354](https://pkg.go.dev/vuln/GO-2026-6354) and
[GO-2026-6355](https://pkg.go.dev/vuln/GO-2026-6355). The upstream module
requirements are in [x/crypto v0.56.0 go.mod](https://github.com/golang/crypto/blob/v0.56.0/go.mod)
and [x/text v0.41.0 go.mod](https://github.com/golang/text/blob/v0.41.0/go.mod).

`go.sum` retains some older checksums needed to authenticate graph history;
they are not selected versions. The build script audits the executable's
actual module metadata and refuses anything other than the reviewed crypto
and compression versions. No dependency downgrade, scanner suppression, or
vulnerability allowlist is used to close these findings.

### Rebuild and integration

```powershell
./scripts/build-hysteria-engine.ps1 -Platform windows -Architecture amd64 `
    -OutputDirectory out/.codex-tmp/hysteria-rhy20003/windows-amd64
```

The script verifies the upstream archive, all six module files, workspace
files, overlay, license, actual linked dependency versions, and two identical
executable builds. It also preserves the unstripped, no-inlining openpgp
symbol audit and the native Windows version/commit/target checks.

| Material | Bytes | SHA-256 |
| --- | ---: | --- |
| Combined Windows patch | 15274 | `fac18dc1ef7dfc6b51577125761b1e5626178541be3e1414c1f14ed0c8dfb767` |
| Windows `hysteria.exe` | 23790080 | `52797422270903ba5260e018537ab31551dd749a3649f8769bb4724e7843d181` |

The bundle contains the upstream archive, combined patch, license, executable,
and `hysteria.manifest.json`; loose reviewed module files are not shipped.
The archive plus patch reconstructs them. New Windows manifest fields are
`dependencyCryptoVersion`, `dependencyTextVersion`, and upstream/reviewed
hashes for `go.work` and `go.work.sum` (`go_work*` and `go_work_sum*`). The
existing six module hash pairs are retained with updated reviewed values.

Package integration must select the Windows-only patch and executable pins,
require `RHY20003`, and update the Windows provisioning and extracted-package
verifier together. A build candidate alone does not update an installed
engine or an already-created ZIP/MSI. The executable remains an explicitly
unsigned reproducible source build; pinning is not Authenticode signing.

## Linux AMD64 RHY2L004

The 0.6.10 refresh uses Go 1.26.11 and the approved modules in
`windows-go-1.26.11-dependencies.json`. The Linux staging helper verifies the
local module archives and compares Pion DTLS sources to the retained upstream
archive. It applies the dependency update to a copy of the reviewed Linux
routing source. The build uses the staged vendor tree with `GOPROXY=off`.

The AMD64 receipt binds the refreshed source tree, both independent builds,
the openpgp symbol audit, and the dependency record. The ARM64 RHY2L004
receipt continues to use the Go 1.26.6 source and executable pins.

## Verification scope

The 2026-09-23 Windows candidate completed the canonical script with exit 0:
both stripped builds matched the pin above, as did a separate discovery build
using a different clean build cache. Native Windows `version`, expected
unsigned Authenticode state, dependency metadata, and the no-openpgp symbol
gate passed. Focused tests passed **32/32 Hysteria top-level cases across four
packages** and **6/6 upstream SSH security regression cases**. These unit tests
executed as Linux binaries in the pinned container, not as native Windows
network integration tests.

Evidence and the five-file candidate bundle are under
`.codex-tmp/hysteria-crypto-20260923/`: `canonical-build.log`,
`focused-tests.log`, `crypto-regression-tests.log`, `binary-modules.log`, and
`candidate/hysteria.manifest.json`. The manifest is 3471 bytes with SHA-256
`138894bb19732bd4d1765442984c807344e49931e77fde6551844b3728239363`.

Source-level compatibility checks use the exact pinned toolchain and patched
graph. The focused Hysteria packages are `extras/obfs`,
`extras/sniff/internal/quic`, `core/internal/protocol`, and
`core/internal/frag`. The upstream SSH regression cases cover source-address
authentication policy, pre-establishment traffic, rejected channels,
unexpected messages, and publication of fully initialized channels.

Tests run in a container with `--network none` and `GOPROXY=off` after their
compile dependencies have been fetched. This is isolated protocol/unit-test
evidence, not a live provider connection, packet-capture, power-cycle, or
installed LocalSystem service acceptance. The final package requires its own
fresh security scan; this directory does not assert a globally clean SBOM.
