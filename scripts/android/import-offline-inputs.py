"""Import safe, measured Android build inputs once from a read-only source tree.

Only this migration helper takes a source snapshot. All maintained stage/build
commands use the resulting live-tree inputs under out/android/offline.
No Git, network, signing, keystore, or installed machine configuration is used.
"""
import argparse
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "out/android/offline"
DENIED = {".git", "secrets", "__pycache__"}
EXTENSIONS = {".key", ".pem", ".pfx", ".jks", ".keystore"}


def allowed(path):
    return (not any(p.lower() in DENIED for p in path.parts)
            and not path.name.lower().startswith(".env")
            and path.suffix.lower() not in EXTENSIONS)


def sha(path):
    result = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def copy_safe(source, target, records):
    if not allowed(source) or source.is_symlink():
        return
    if target.is_symlink() or not target.resolve().is_relative_to(DEST.resolve()):
        raise RuntimeError("Import target is linked or outside the local input directory: " + str(target))
    if source.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        for item in sorted(source.iterdir()):
            copy_safe(item, target / item.name, records)
    elif source.is_file():
        digest = sha(source)
        if target.exists():
            if sha(target) != digest:
                raise RuntimeError("Refusing to overwrite differing input: " + str(target))
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        records[target.relative_to(ROOT).as_posix()] = digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--apk", action="store_true", help="Also import Qt, Gradle and native APK inputs")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if source == ROOT or not DEST.resolve().is_relative_to(ROOT) or str(DEST.resolve()).lower().startswith("w:"):
        raise RuntimeError("Expected a separate read-only input tree and a local writable destination")
    receipts = source / "out/apk/a4-go-combined/artifacts"
    native = json.loads((receipts / "libdevour-go-engines.manifest.json").read_text(encoding="utf-8"))
    if sha(receipts / "libdevour-go-engines.so") != native["sha256"]:
        raise RuntimeError("Source native bytes differ from android.8 provenance")
    measured = {}
    for item in native["sourceInventories"]:
        inventory = source / item["path"]
        if sha(inventory) != item["sha256"]:
            raise RuntimeError("Source inventory changed: " + item["path"])
        for relative, digest in json.loads(inventory.read_text(encoding="utf-8")).items():
            path = source / relative
            if not allowed(path) or path.is_symlink() or sha(path) != digest:
                raise RuntimeError("Source inventory mismatch or unsafe name: " + relative)
            measured[relative] = digest
    records = {}
    for engine in ("wireguard-go", "amneziawg-go", "sing-box"):
        copy_safe(source / "out/deps" / engine, DEST / "upstream" / engine, records)
    copy_safe(source / "out/apk/a4-go-combined/_mod", DEST / "go-mod-cache", records)
    # `go mod tidy` considers optional/platform test dependencies which are not
    # expanded in A4's working module cache. Preserve the three historical file
    # proxy caches as well; they are the original A4 offline fallback chain.
    for cache in ("go-android-cache", "go-android-awg-cache", "go-android-sing-box-cache"):
        copy_safe(source / "out/.codex-tmp" / cache / "mod/cache/download",
                  DEST / "go-proxies" / cache, records)
    for name in ("go.mod", "go.sum"):
        copy_safe(source / "out/apk/a4-go-combined" / name, DEST / name, records)
    for name in ("libdevour-go-engines.manifest.json", "upstream-source-inputs.json", "staged-source-inputs.json", "adapter-inputs.json"):
        copy_safe(receipts / name, DEST / "provenance/android8" / name, records)
    for engine, folder, library in (
            ("wireguard", "android-wireguard", "libdevour-wg-go"),
            ("amneziawg", "android-amneziawg", "libdevour-awg-go"),
            ("sing-box", "android-sing-box", "libdevour-sing-box")):
        for suffix in (".so", ".manifest.json"):
            copy_safe(source / "out" / folder / "arm64-v8a" / (library + suffix),
                      DEST / "candidates" / engine / (library + suffix), records)
    copy_safe(source / "out/android-sing-box/arm64-v8a/sing-box-license.txt",
              DEST / "candidates/sing-box/sing-box-license.txt", records)
    if args.apk:
        for origin, target in (
                ("out/qt6.11-android-ssl", "qt6.11-android-ssl"),
                ("out/build/android-openvpn3-arm64-v8a/vcpkg_installed", "vcpkg_installed"),
                ("out/deps/openvpn3", "upstream/openvpn3"),
                ("out/gradle", "gradle-seed"),
                ("out/android-native-candidates/openvpn3/arm64-v8a", "candidates/openvpn3")):
            copy_safe(source / origin, DEST / target, records)
    DEST.mkdir(parents=True, exist_ok=True)
    receipt = {"scope": "MEASURED_OFFLINE_IMPORT_NO_GIT_IDENTITY_CHECK",
               "sourceTree": str(source), "sourceNativeSha256": native["sha256"],
               "sourceManifestSha256": sha(receipts / "libdevour-go-engines.manifest.json"),
               "sourceInventoriesVerified": len(measured), "apkInputs": args.apk,
               "omittedNames": sorted(DENIED | EXTENSIONS) + [".env*"], "files": records}
    (DEST / ("import-apk-receipt.json" if args.apk else "import-go-receipt.json")).write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"importedFiles": len(records), "sourceFilesVerified": len(measured),
                      "destination": str(DEST), "apkInputs": args.apk}, indent=2))


if __name__ == "__main__":
    main()
