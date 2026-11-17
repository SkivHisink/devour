# Windows Xray dependency-security overlay (2026-09-23)

This Windows-only overlay retains Xray v26.3.27 source commit
`d2758a023cd7f4174a5a5fa4ff66e487d4342ba0` and the existing digest-pinned
Go 1.26.6 build. It does not modify Xray source, the signed upstream Wintun
payload, or the independently pinned Linux overlay in the parent directory.

**Current contract RXRY0003:** this `go.mod`/`go.sum` is the module graph of
the vendored source tree `third_party/xray-core` (plus `go mod vendor`).
`scripts/build-windows-engines-from-source.ps1 -Engine xray` builds it
offline, without Docker, the source archive, or the upstream
`Xray-windows-64.zip` (which contains upstream's prebuilt `xray.exe`). The
bundle carries `xray.exe`, its manifest, `xray-license.txt` and the official
signed Wintun 0.14.1 `wintun.dll` + license.

| Material | Bytes | SHA-256 |
| --- | ---: | --- |
| `third_party/xray-core` tree digest (3711 files) | | `f227d78883479cc90f6632a20bad37de54a7014a843b2c02fa911e243696ccae` |
| Windows amd64 `xray.exe` (RXRY0003) | 35728896 | `406dbbb6c493b9ecc16061e063df4ac0d11f6017790f3a30a3bb010e159de2c3` |

The rest of this document records the superseded RXRY0002 Docker build,
which was selected by `scripts/build-xray-engine.ps1 -Platform windows`.

## Dependency changes

| Module | Previous | Windows overlay |
| --- | --- | --- |
| `google.golang.org/grpc` | v1.82.1 | v1.83.2 |
| `golang.org/x/crypto` | v0.53.0 | v0.56.0 |
| `golang.org/x/net` | v0.56.0 | v0.58.0 |
| `golang.org/x/sync` | v0.21.0 | v0.22.0 |
| `golang.org/x/sys` | v0.46.0 | v0.47.0 |
| `golang.org/x/text` | v0.39.0 | v0.41.0 |
| `golang.org/x/mod` | v0.37.0 | v0.38.0 |
| `golang.org/x/tools` | v0.47.0 | v0.48.0 |
| `google.golang.org/genproto/googleapis/rpc` | v0.0.0-20260414002931-afd174a4e478 | v0.0.0-20260526163538-3dc84a4a5aaa |

The last seven changes are minimum-version selection consequences of the
first two. `go get google.golang.org/grpc@v1.83.2 golang.org/x/crypto@v0.56.0`
followed by `go mod tidy` in the pinned source produced this exact overlay.
The Go directive is normalized from `1.26` to `1.26.0`. No `replace`, toolchain
auto-upgrade, advisory suppression, or scanner threshold change is used.

Official compatibility and security references:

- [gRPC v1.83.2 release](https://github.com/grpc/grpc-go/releases/tag/v1.83.2)
  also fixes rejection of requests missing both authority and Host headers;
  [its module](https://github.com/grpc/grpc-go/blob/v1.83.2/go.mod) requires Go 1.25.
- [gRPC receive-buffer exhaustion advisory](https://github.com/grpc/grpc-go/security/advisories/GHSA-vp52-pcj8-j9qc)
  is fixed starting with v1.83.1.
- [x/crypto v0.56.0 module](https://github.com/golang/crypto/blob/v0.56.0/go.mod)
  requires Go 1.26, supported by the retained Go 1.26.6 toolchain.
- [GO-2026-6303](https://pkg.go.dev/vuln/GO-2026-6303),
  [GO-2026-6354](https://pkg.go.dev/vuln/GO-2026-6354), and
  [GO-2026-6355](https://pkg.go.dev/vuln/GO-2026-6355) are fixed in this overlay.

## Exact pins and integration

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `go.mod` | 2026 | `41fe9d8813caefc68dd7abebd4a1a6ae54283c96943d650ccc418c1ed5c9a07a` |
| `go.sum` | 14167 | `725284cd11ee35039dbec59b4a86f595a6441aec1d3cfadde11e509641822284` |
| Windows amd64 `xray.exe` | 35731968 | `5f0885526feadd847dadb3dc3c880f168551dd9676c6a927a8ced52b936dc726` |

Build a new bundle directory, without replacing a previous candidate:

```powershell
./scripts/build-xray-engine.ps1 -Platform windows -Architecture amd64 `
    -OutputDirectory out/.codex-tmp/xray-security-20260923/reproduced
```

The script independently verifies source/archive/overlay pins, builds an
unstripped same-input symbol-audit twin, rejects linked OpenPGP symbols, builds
the stripped executable, and enforces its exact size/hash, embedded version,
and retained Wintun signature. An old candidate fails its executable pin.

Package integration must use Windows-specific overlay size/hash constants;
the shared/Linux constants must not be repointed at this overlay. Set the
Windows executable and manifest inputs together. The final ZIP/MSI and
release-security gate must be rebuilt and rerun by the integration owner.
Engine verification is not live network/device acceptance.

## Verification scope

Task-local evidence is recorded under
`out/.codex-tmp/xray-security-20260923/`. The initial candidate build uses the
exact production flags and the second build uses the production script with
a new source directory and empty module/build cache. Both use
`golang@sha256:116d58cbd88c1297624acc6e967a060012422bacf9930927e23fb719189c6f36`.

Focused upstream security regressions run with `-race -count=1`:

- gRPC receive-buffer compaction, error-counter reset, large-buffer and
  disabled-compaction cases; missing authority/Host rejection.
- x/crypto source-address enforcement for all authentication callbacks,
  undecided outbound/inbound channels, rejected channels, bogus-message
  teardown and initialization publication.

Xray's own gRPC configuration/user-agent, common crypto, and VLESS encoding
tests are cross-compiled with the same pinned Go image and executed natively
on Windows. No external Reality endpoint or production credentials are used.
The upstream Reality integration scenario requires a public Google endpoint
and is deliberately outside this bounded, local verification scope.

The candidate is scanned with the repository's exact public Syft/Grype pins
and the 2026-09-22 database, with `--fail-on high`. The existing unstripped
OpenPGP symbol gate remains enforced; no finding is hidden or waived.

Completed evidence on 2026-09-23:

- Two independent Windows builds matched the executable pin above. The second
  production-script build passed the symbol, source/module, version and Wintun
  checks and emitted `reproduced/xray.manifest.json`.
- `go mod verify`: all modules verified.
- Six x/crypto security test groups and five targeted gRPC security groups
  passed with the race detector. Logs: `crypto-security-tests.log` and
  `grpc-security-tests.log`.
- Native Windows Xray tests: 4 gRPC, 5 common-crypto and 3 VLESS-encoding
  groups passed. Logs: `windows-grpc-tests.log`, `xray-crypto-tests.exe.log`
  and `xray-vless-tests.exe.log`.
- Syft independently identified grpc v1.83.2, x/crypto v0.56.0 and Go 1.26.6
  in `xray.sbom.json`; `windows-build-info.txt` records Go's binary metadata.
- Grype `--fail-on high` exited 0 with the pinned database schema v6.1.9,
  built 2026-09-22T06:30:41Z. `xray.vulnerabilities.grype.json` has no High,
  Critical or Medium matches. The one retained module-level Unknown match is
  GO-2026-5932 (OpenPGP); the same-input unstripped symbol audit proves
  `goOpenPgpLinked=false`. This finding is not suppressed from the report.
- The final ZIP/MSI scan and live acceptance remain integration-owner gates,
  not claims made by this standalone engine result.
