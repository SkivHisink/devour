"""Record A4 measured byte provenance without invoking Git or any network client.

The source commits below are declared pins from existing snapshot manifests.
The two complete file inventories identify the actual copied and staged bytes;
they do not imply a new checkout/commit identity verification.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "out/android/combined-go"
ARTIFACTS = WORK / "artifacts"
GO_VERSION = "1.26.12"
GO = Path(os.environ.get("DEVOUR_ANDROID_COMBINED_GO_EXECUTABLE") or
          ROOT / f"out/toolchains/go{GO_VERSION}-windows-amd64/go/bin/go.exe")
NDK = ROOT / "out/toolchains/android-sdk/ndk/27.2.12479018"
BIN = NDK / "toolchains/llvm/prebuilt/windows-x86_64/bin"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--evidence-dir", type=Path, default=ROOT / "out/diag/m047b")
parser.add_argument("--test-scope", choices=["full", "synthetic-no-engines"], default="full")
args = parser.parse_args()
evidence_dir = args.evidence_dir.resolve()
if not evidence_dir.is_relative_to(ROOT.resolve()):
    raise RuntimeError("Build evidence must stay inside the live repository")

def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

def allowed(path):
    return (not any(part in {".git", "secrets", "__pycache__"} for part in path.parts)
            and not path.name.startswith(".env")
            and path.suffix.lower() not in {".pfx", ".key", ".pem", ".jks", ".keystore"})

def inventory(folder):
    output = {}
    for path in sorted(folder.rglob("*")):
        if not allowed(path):
            continue
        if path.is_symlink():
            raise RuntimeError("Refusing symlink source inventory: " + str(path))
        if path.is_file():
            output[path.relative_to(ROOT).as_posix()] = sha(path)
    return output

def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

def capture(name, arguments):
    result = subprocess.run([str(p) for p in arguments], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    text = result.stdout.decode("utf-8", errors="strict")
    (ARTIFACTS / name).write_text(text, encoding="utf-8")
    return text

ARTIFACTS.mkdir(exist_ok=True)
library = ARTIFACTS / "libdevour-go-engines.so"
header = library.read_bytes()[:64]
if header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != 183:
    raise RuntimeError("Output is not little-endian ELF64 AArch64")
audit = capture("elf-audit.txt", [BIN / "llvm-readelf.exe", "-h", "-l", "-d", "-n", library])
needed = re.findall(r"\(NEEDED\).*?\[(.+?)\]", audit)
if sorted(needed) != sorted(["liblog.so", "libdl.so", "libc.so"]):
    raise RuntimeError("Unexpected DT_NEEDED: " + repr(needed))
if "Library soname: [libdevour-go-engines.so]" not in audit:
    raise RuntimeError("Wrong SONAME")
alignments = re.findall(r"^\s+LOAD\s+.*?\s(0x[0-9a-f]+)\s*$", audit, re.M)
if not alignments or any(int(value, 16) < 16384 for value in alignments):
    raise RuntimeError("ELF load segments are not aligned to 16 KiB")
symbols = capture("exported-symbols.txt", [BIN / "llvm-nm.exe", "-D", "--defined-only", library])
required = ["rbwgTrafficStatistics", "rbawgTrafficStatistics", "rbtunMuxOpen", "rbtunMuxClose"]
for prefix in ["rbwg", "rbawg"]:
    required.extend(prefix + method for method in ["AwaitStopped", "OpenOnMux", "MuxActivate", "MuxIsActive", "SetKeepalive", "Probe", "ProbeEntry", "SetAddressMap"])
for method in ["nativeOpen", "nativeClose"]:
    required.append("Java_app_devour_client_DevourTunnelMuxNativeBridge_" + method)
for cls in ["DevourWireGuardNativeBridge", "DevourAmneziaWireGuardNativeBridge"]:
    for method in ["nativeOpenEmptyDevice", "nativeSocketV4", "nativeSocketV6", "nativeApplyBinaryConfiguration",
                   "nativeHealthy", "nativeClose", "nativeAwaitStopped", "nativeHandshakeAgeSeconds", "nativeTrafficStatistics",
                   "nativeOpenOnMux", "nativeMuxActivate", "nativeMuxIsActive", "nativeSetKeepalive", "nativeProbe", "nativeProbeEntry",
                   "nativeSetAddressMap"]:
        required.append("Java_app_devour_client_" + cls + "_" + method)
for method in ["nativeStart", "nativeHealthy", "nativeClose"]:
    required.append("Java_app_devour_client_DevourUserspaceNativeBridge_" + method)
for method in ["nativeSelect", "nativeDrain"]:
    required.append("Java_app_devour_client_DevourTrafficJournal_" + method)
exported = set(re.findall(r"^\S+\s+\S+\s+(\S+)$", symbols, re.M))
missing = sorted(set(required) - exported)
if any(symbol in exported for symbol in ["wgTurnOn", "awgTurnOn", "wgGetConfig", "wgVersion"]):
    raise RuntimeError("Forbidden legacy configuration API exported")
if missing:
    raise RuntimeError("Missing JNI entry points: " + repr(missing))
buildinfo = capture("go-buildinfo.txt", [GO, "version", "-m", library])
if not buildinfo.splitlines()[0].endswith(f": go{GO_VERSION}"):
    raise RuntimeError("Unexpected Go build version")

upstream = {}
for name, manifest in [
    ("wireguard-go", "out/android/offline/candidates/wireguard/libdevour-wg-go.manifest.json"),
    ("amneziawg-go", "out/android/offline/candidates/amneziawg/libdevour-awg-go.manifest.json"),
    ("sing-box", "out/android/offline/candidates/sing-box/libdevour-sing-box.manifest.json")]:
    source = json.loads((ROOT / manifest).read_text(encoding="utf-8"))
    keys = ("wireguardGoCommit",) if name == "wireguard-go" else (
        ("amneziaWgCommit", "amneziaWgTree", "amneziaWgTag") if name == "amneziawg-go" else
        ("singBoxCommit", "singBoxTree", "singBoxTag"))
    upstream[name] = {key: source[key] for key in keys}
    upstream[name].update({"pinEvidence": manifest, "pinEvidenceSha256": sha(ROOT / manifest),
                           "identityVerification": "DECLARED_EXISTING_SNAPSHOT_PIN_NO_GIT_EXECUTED"})

original, staged, adapters = {}, {}, {}
for name in upstream:
    original.update(inventory(ROOT / "out/android/offline/upstream" / name))
    staged.update(inventory(WORK / "sources" / name))
for folder in ["android/wireguard-go-fork", "android/amneziawg-go-fork",
               "android/sing-box-fork", "mobile/sing-box-fork", "android/go-engines-fork"]:
    adapters.update(inventory(ROOT / folder))
for name in ["stage-combined-go.py", "augment-combined-go.py", "build-combined-go.ps1",
             "record-combined-go-provenance.py", "device_test.go.template", "fd_test.go.template"]:
    path = ROOT / "scripts/android" / name
    adapters[path.relative_to(ROOT).as_posix()] = sha(path)
for name in ["go.mod", "go.sum"]:
    path = ROOT / "packaging/android-combined-go-security" / name
    adapters[path.relative_to(ROOT).as_posix()] = sha(path)
    if sha(WORK / name) != adapters[path.relative_to(ROOT).as_posix()]:
        raise RuntimeError("Staged dependency manifest differs from the reviewed record: " + name)
for folder in ["wgapi", "awgapi", "singapi", "trafficjni", "tunmux", "packetjournal"]:
    staged.update(inventory(WORK / folder))
staged.update(inventory(WORK / "_fdtests"))
for name in ["main.go", "go.mod", "go.sum", "base-receipt.json"]:
    path = WORK / name
    staged[path.relative_to(ROOT).as_posix()] = sha(path)

write_json(ARTIFACTS / "upstream-source-inputs.json", original)
write_json(ARTIFACTS / "staged-source-inputs.json", staged)
write_json(ARTIFACTS / "adapter-inputs.json", adapters)
write_json(WORK / "adapter-inputs.json", adapters)
source_inventories = []
for name in ["upstream-source-inputs.json", "staged-source-inputs.json", "adapter-inputs.json"]:
    path = ARTIFACTS / name
    source_inventories.append({"path": path.relative_to(ROOT).as_posix(), "sha256": sha(path),
                              "files": len(json.loads(path.read_text(encoding="utf-8")))})

evidence = {}
for name in ["build-flow-go-build.log", "build-flow-go-test.log"]:
    path = evidence_dir / name
    evidence[path.relative_to(ROOT).as_posix()] = sha(path)
for name in ["elf-audit.txt", "exported-symbols.txt", "go-buildinfo.txt", "wgapi-go-export.h", "awgapi-go-export.h"]:
    path = ARTIFACTS / name
    evidence[path.relative_to(ROOT).as_posix()] = sha(path)

base_receipt = json.loads((WORK / "base-receipt.json").read_text(encoding="utf-8"))
for relative, digest in base_receipt["sources"].items():
    if sha(ROOT / relative) != digest:
        raise RuntimeError("Live fork or build script changed after staging: " + relative)
for path in sorted((ROOT / "android/go-engines-fork/a4").rglob("*")):
    if path.is_file() and allowed(path):
        staged_path = WORK / path.relative_to(ROOT / "android/go-engines-fork/a4")
        if sha(staged_path) != sha(path):
            raise RuntimeError("A4 staged extension differs from source overlay: " + str(path))
for package, prefix in [("wgapi", "rbwg"), ("awgapi", "rbawg")]:
    header = (ARTIFACTS / (package + "-go-export.h")).read_text(encoding="utf-8")
    for method in ["AwaitStopped", "OpenOnMux", "MuxActivate", "MuxIsActive", "SetKeepalive", "Probe", "ProbeEntry", "SetAddressMap"]:
        if not re.search(r"extern int32_t " + prefix + method + r"\(", header):
            raise RuntimeError("Generated c-shared header missing typed int32_t export: " + prefix + method)
if "unix.Close(fd)" in (WORK / "wgapi/standby-android.go").read_text(encoding="utf-8"):
    raise RuntimeError("Mux open must not double-close a descriptor consumed by the factory")

manifest = {
    "contract": "RBGO0001", "abi": "arm64-v8a", "apiLevel": 28,
    "library": library.name, "bytes": library.stat().st_size, "sha256": sha(library),
    "goVersion": GO_VERSION, "goExecutableSha256": sha(GO), "ndkRevision": "27.2.12479018",
    "singleGoRuntime": True, "buildTags": "linux,with_gvisor,with_quic,with_utls",
    "upstreamPins": upstream, "adapterInputs": adapters, "sourceInventories": source_inventories,
    "evidence": evidence, "jniEntryPointsVerified": required, "elfLoadAlignment": 16384,
    "dtNeeded": needed, "bootstrapHandshakeWithZeroPeriodicKeepalive": True,
    "trafficStatistics": "DIRECT_DEVICE_PEER_ATOMIC_RX_TX_SUM_NO_UAPI_OR_UID_TOTALS_INT64_SATURATION",
    "trafficStatisticsAvailability": "WG_AWG_CONFIGURED_LIVE_DEVICE_ONLY_NULL_WHEN_UNAVAILABLE",
    "baseReceipt": base_receipt,
    "sharedTun": "ONE_REAL_TUN_OWNER_ONE_ACTIVE_USER_PORT_ANY_ATTACHED_LATE_REPLY_WRITER_MAKE_BEFORE_BREAK",
    "congestedSwitch": "UNACCEPTED_READ_BATCH_REROUTED_TO_CURRENT_ACTIVE_PORT_WITHOUT_ACTIVATION_DROP",
    "inactiveReserve": "INDEPENDENT_WG_AWG_PORT_KEEPALIVE_AND_ENCRYPTED_ICMP_PROBE_WITHOUT_USER_TRAFFIC",
    "reserveAddressMap": "STATELESS_TUN_TO_ENGINE_LOCAL_AND_DNS_REWRITE_RFC1624_CHECKSUMS_PROBES_MATCHED_BEFORE_REWRITE",
    "egressProbe": {"jni": "nativeProbe(int,byte[4])->int", "success": 1, "timeout": 0, "unavailable": -1,
                    "timeoutMs": 1500, "targetIPv4": "1.1.1.1", "underlaySockets": False,
                    "authentication": "PER_PORT_ENCRYPTED_REPLY_EXACT_256_BIT_RANDOM_CHALLENGE_SRC_DST_IPV4_ICMP_CHECKSUMS",
                    "replyDelivery": "MATCHING_AND_RECENT_DUPLICATE_REPLIES_CONSUMED_BEFORE_REAL_TUN",
                    "scope": "PUBLIC_ICMP_ROUNDTRIP_ONLY_TIMEOUT_CAN_BE_ICMP_FILTERING_NOT_ENTRY_DEATH"},
    "entryProbe": {"jni": "nativeProbeEntry(int)->int", "success": 1, "timeout": 0, "unavailable": -1,
                   "timeoutMs": 1500, "pollIntervalMs": 50, "protocolRateGuard": "PRESERVED_UNAVAILABLE_WHEN_TOO_RECENT",
                   "authentication": "NEW_COMPLETED_PROTOCOL_HANDSHAKE_TIMESTAMP_AFTER_CALL_BASELINE"},
    "lifetime": "MONOTONIC_MUX_ENGINE_HANDLES_CAPTURED_BINDING_OBJECT_IDENTITY_CLOSE_CANCELS_PORT_PROBE",
    "jniGeneratedCHeaderVerified": True,
    "handshakeAge": "AUTHENTICATED_PROTOCOL_TIMESTAMP_ONLY_MINUS_ONE_BEFORE_COMPLETION",
    "tunDescriptorOwnership": "FACTORY_CONSUMES_ALL_PATHS_OSFILE_CLOSE_CANCELS_FINALIZER_NO_ADAPTER_FALLBACK_CLOSE",
    "factoryOwnershipTestScope": "EXACT_LINUX_FACTORY_BODY_WITH_IN_MEMORY_FD_OSFILE_FINALIZER_MODEL_ON_WINDOWS",
    "acceptance": "CANDIDATE_ONLY_NOT_DEVICE_ACCEPTED",
    "provenanceScope": "MEASURED_SOURCE_BYTES_AND_PIN_REFERENCES_NO_FRESH_GIT_IDENTITY_CHECK",
    "hostTestScope": args.test_scope,
    "omittedSourceNames": [".git", ".env*", "*.pfx", "*.key", "*.pem", "secrets", "__pycache__"]
}
write_json(ARTIFACTS / "libdevour-go-engines.manifest.json", manifest)
print(json.dumps({"library": str(library), "bytes": manifest["bytes"], "sha256": manifest["sha256"],
                  "manifest": str(ARTIFACTS / "libdevour-go-engines.manifest.json"),
                  "upstreamSourceFiles": len(original), "stagedSourceFiles": len(staged),
                  "adapterInputs": len(adapters), "jniEntryPoints": len(required)}, indent=2))
