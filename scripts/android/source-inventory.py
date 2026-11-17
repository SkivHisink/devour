"""Measure local Android/shared source inputs before or after an APK build."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DENIED = {".git", "secrets", "__pycache__"}
EXTENSIONS = {".key", ".pem", ".pfx", ".jks", ".keystore"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    files = [ROOT / name for name in ("CMakeLists.txt", "CMakePresets.json", "vcpkg.json", "vcpkg-configuration.json")]
    for name in ("src", "include", "app", "android", "mobile", "qml", "cmake", "scripts/android"):
        folder = ROOT / name
        if folder.is_dir():
            files.extend(folder.rglob("*"))
    inventory = {}
    for path in sorted(set(files)):
        if (not path.is_file() or path.is_symlink() or any(p.lower() in DENIED for p in path.parts)
                or path.name.lower().startswith(".env") or path.suffix.lower() in EXTENSIONS):
            continue
        inventory[path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.compare:
        previous = json.loads(args.compare.read_text(encoding="utf-8"))
        changed = sorted(name for name in set(previous) | set(inventory) if previous.get(name) != inventory.get(name))
        if changed:
            raise RuntimeError("Source inputs changed during build: " + ", ".join(changed))
    print("PASS source files=" + str(len(inventory)) + (" unchanged" if args.compare else " measured"))


if __name__ == "__main__":
    main()
