# Android offline build from the live tree

Run commands in the live repository after loading its `dev-live.cmd` build
environment. The scripts derive all paths from their own location. They use the
existing read-only toolchains under `out/toolchains`, host Qt 6.11.0 under
`D:/Qt`, six workers, and process-local `TEMP`/`TMP` under `out/diag/tmp`.
They do not start the application, a VPN engine, an emulator or a device, and
they do not sign APKs or access keystores.

The one-time migration command is the only command with a source-tree argument:

```powershell
$python = 'C:/Program Files (x86)/Microsoft Visual Studio/Shared/Python39_64/python.exe'
& $python scripts/android/import-offline-inputs.py --source <read-only-source-tree> --apk
```

It verifies the Android.8 receipt and source inventories and imports upstream
source, Go module cache, historical candidates, Qt kit, vcpkg packages and Gradle
cache into `out/android/offline`. Secret filenames, Git metadata and symlinks
are excluded. Existing differing files cause an error rather than an overwrite.
`sourceTree` in the import receipt is historical provenance; the maintained
stage/build commands never dereference that source path.

```powershell
$python = 'C:/Program Files (x86)/Microsoft Visual Studio/Shared/Python39_64/python.exe'
& $python scripts/android/stage-combined-go.py
powershell -NoProfile -File scripts/android/build-combined-go.ps1 -Step test *> out/diag/m047b/build-flow-go-test.log
powershell -NoProfile -File scripts/android/build-combined-go.ps1 -Step build *> out/diag/m047b/build-flow-go-build.log
powershell -NoProfile -File scripts/android/build-combined-go.ps1 -Step headers
& $python scripts/android/record-combined-go-provenance.py
powershell -NoProfile -File scripts/android/test-qml.ps1
powershell -NoProfile -File scripts/android/build-apk.ps1
& $python scripts/android/audit-apk.py out/android/artifacts/Devour-0.6.0-6000100-arm64-unsigned.apk --version 0.6.0
```

Capture Go test/build output in `out/diag/m047b/build-flow-go-test.log` and
`build-flow-go-build.log`, respectively, before running the provenance command.
The optional `-Step tidy` examines dependencies for upstream platforms and tests
outside this Android build. Those optional modules are not all present offline
(the original A1 tidy attempt has the same limitation); it is not a prerequisite
for the pinned build or host test steps, which use the measured `go.mod`/`go.sum`.
The host test step exercises only tunmux, binary parsers and device/fd ownership
contracts; it does not start the product. The tunmux tests include in-memory and
localhost-only protocol fixtures inherited from A4. `test-qml.ps1` exercises
`tst_AndroidResponsive` with the existing desktop host QuickTest runner and a
hashed copy of the live production QML, substituting the platform selector.
APK configure uses the freshly built combined runtime and measured source
receipts. It builds OpenVPN3 from the exact `out/android/src-git/openvpn3`
checkout, with a generated include overlay for the Android TUN journal hooks.
All download/restore paths are offline: Go uses its imported
file cache with `,off`, Gradle initialization forces offline mode, SDK download
is disabled by imported Gradle properties, and vcpkg manifest installation is
disabled. `configure-apk.ps1` can be run separately for configure-only diagnosis.

For a build that forbids starting even localhost VPN engines, use
`build-combined-go.ps1 -Step test-safe` instead of `-Step test`, and run
`scripts/verify-android-native-wait.ps1` for the synthetic terminal-wait checks.
The safe step selects only in-memory mux/probe/address-map tests, binary parsers
and descriptor-owner fixtures. Record this narrower scope with
`record-combined-go-provenance.py --test-scope synthetic-no-engines`.
Its `--evidence-dir <directory>` selects the directory containing this build's
`build-flow-go-build.log` and `build-flow-go-test.log`; the default remains
`out/diag/m047b`. Provenance requires both Go and JNI terminal-wait exports and
the generated typed wait declarations.

Set process-local `DEVOUR_ANDROID_BUILD_ROOT` and
`DEVOUR_ANDROID_EVIDENCE_DIR` to separate Android build and evidence directories
when another build is running. Both overrides must stay inside the live
repository. A fresh build directory uses the current Android UI version default;
an existing CMake cache retains its explicit version value.

Staging refuses an existing `out/android/combined-go` directory to preserve its
evidence. Preserve previous output under another local path before a fresh
stage. A rebuilt engine intentionally requires review and updating the exact
combined-runtime binary/manifest pins in `cmake/AndroidCombinedGoEngines.cmake`.
The provenance identifies measured bytes and declared historical pins; it makes
no claim that a fresh Git identity check or Android device acceptance occurred.

`audit-apk.py --reference <previous.apk>` additionally writes an entry-by-entry
hash comparison. It checks the display version, ARM64 ABI, single Go runtime,
uncompressed 16 KiB aligned native libraries and `extractNativeLibs=false`.
For example, append `--reference 'D:/path/to/android8.apk'` to the audit command
above to compare with a previous Android APK. Its combined Go check admits only
the measured raw library or its exact NDK `--strip-unneeded` derivative.
`build-apk.ps1` copies the final unsigned APK into `out/android/artifacts` under
its display version and refuses to overwrite a differing previous artifact.
Use `build-apk.ps1 -JournalTest` with a fresh `DEVOUR_ANDROID_BUILD_ROOT` to
verify the unsigned package with provider lifecycle disabled and no provider
verification inputs. This build uses the `journal-test-unsigned.apk` suffix.
