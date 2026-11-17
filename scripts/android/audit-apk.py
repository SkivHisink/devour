"""Audit an unsigned live-tree APK and optionally compare it with an Android APK."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def inventory(path):
    result = {}
    with zipfile.ZipFile(path) as archive, path.open("rb") as raw:
        for info in archive.infolist():
            if info.is_dir():
                continue
            data = archive.read(info)
            raw.seek(info.header_offset)
            header = raw.read(30)
            name_bytes, extra_bytes = struct.unpack_from("<HH", header, 26)
            offset = info.header_offset + 30 + name_bytes + extra_bytes
            result[info.filename] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                     "compression": info.compress_type, "offset": offset}
    return result


def has_apk_signing_block(path):
    with path.open("rb") as handle:
        handle.seek(0, 2)
        tail_size = min(handle.tell(), 65557)
        handle.seek(-tail_size, 2)
        tail = handle.read(tail_size)
        end = tail.rfind(b"PK\x05\x06")
        if end < 0:
            raise RuntimeError("ZIP end record is missing")
        central_offset = struct.unpack_from("<I", tail, end + 16)[0]
        if central_offset < 24:
            return False
        handle.seek(central_offset - 16)
        return handle.read(16) == b"APK Sig Block 42"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "out/diag/m047b/build-flow-apk-audit.json")
    args = parser.parse_args()
    current = inventory(args.apk)
    native = {name: value for name, value in current.items() if name.startswith("lib/") and name.endswith(".so")}
    if not native or any(not name.startswith("lib/arm64-v8a/") for name in native):
        raise RuntimeError("APK is missing native libraries or contains another ABI")
    for name, value in native.items():
        if value["compression"] != zipfile.ZIP_STORED or value["offset"] % 16384:
            raise RuntimeError("Native entry is not uncompressed and 16 KiB aligned: " + name)
    for required in ("libdevour-go-engines.so", "libdevour-openvpn3.so", "libDevour_arm64-v8a.so"):
        if "lib/arm64-v8a/" + required not in native:
            raise RuntimeError("Required native entry missing: " + required)
    for old in ("libdevour-wg-go.so", "libdevour-awg-go.so", "libdevour-sing-box.so"):
        if "lib/arm64-v8a/" + old in native:
            raise RuntimeError("APK has another Go runtime: " + old)
    combined = ROOT / "out/android/combined-go/artifacts/libdevour-go-engines.so"
    raw_hash = hashlib.sha256(combined.read_bytes()).hexdigest()
    # Release deployment strips unneeded symbols. Reproduce that compiler-only
    # transformation on a temporary copy, never alter the measured raw library.
    temporary = ROOT / "out/diag/tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="apk-audit-", dir=temporary) as folder:
        if not Path(folder).resolve().is_relative_to(temporary.resolve()):
            raise RuntimeError("Temporary audit directory escaped the live workspace")
        stripped = Path(folder) / combined.name
        strip = ROOT / "out/toolchains/android-sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-strip.exe"
        subprocess.run([str(strip), "--strip-unneeded", "-o", str(stripped), str(combined)], check=True)
        stripped_hash = hashlib.sha256(stripped.read_bytes()).hexdigest()
    packaged_hash = native["lib/arm64-v8a/libdevour-go-engines.so"]["sha256"]
    if packaged_hash not in {raw_hash, stripped_hash}:
        raise RuntimeError("APK combined Go runtime differs from the measured live build or its exact stripped derivative")
    aapt = ROOT / "out/toolchains/android-sdk/build-tools/36.0.0/aapt2.exe"
    badging = subprocess.check_output([str(aapt), "dump", "badging", str(args.apk)]).decode("utf-8")
    if "versionName='" + args.version + "'" not in badging:
        raise RuntimeError("Unexpected Android display version")
    if "native-code: 'arm64-v8a'" not in badging:
        raise RuntimeError("Unexpected badging ABI")
    xml = subprocess.check_output([str(aapt), "dump", "xmltree", str(args.apk), "--file", "AndroidManifest.xml"]).decode("utf-8")
    if not re.search(r"extractNativeLibs[^\n]*(?:false|\(type 0x12\)0x0(?:\s|$))", xml):
        raise RuntimeError("Native extraction policy is not false")
    result = {"apk": str(args.apk.resolve()), "bytes": args.apk.stat().st_size,
              "sha256": hashlib.sha256(args.apk.read_bytes()).hexdigest(),
              "version": args.version,
              "unsigned": not has_apk_signing_block(args.apk) and not any(
                  re.match(r"META-INF/.*[.](RSA|DSA|EC)$", name) for name in current),
              "entries": current, "nativeEntries": len(native), "badging": badging,
              "combinedGo": {"rawSha256": raw_hash, "strippedSha256": stripped_hash,
                             "packagedSha256": packaged_hash},
              "manifest": xml, "checks": "ARM64_SINGLE_GO_RUNTIME_UNCOMPRESSED_16K_NATIVE_EXTRACT_FALSE_VERSION"}
    if args.reference:
        previous = inventory(args.reference)
        result["reference"] = {"apk": str(args.reference.resolve()),
                               "sha256": hashlib.sha256(args.reference.read_bytes()).hexdigest(),
                               "entries": len(previous)}
        result["comparison"] = {"added": sorted(set(current) - set(previous)),
                                "removed": sorted(set(previous) - set(current)),
                                "changed": sorted(name for name in set(current) & set(previous)
                                                  if current[name]["sha256"] != previous[name]["sha256"]),
                                "identical": sorted(name for name in set(current) & set(previous)
                                                    if current[name]["sha256"] == previous[name]["sha256"])}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key not in {"entries", "badging", "manifest"}}, indent=2))


if __name__ == "__main__":
    main()
