"""Offline, Git-free staging of the live Android single-runtime Go engine.

All writes are under out/android/combined-go; upstream source inputs are copied.
This script records byte provenance; it does not claim fresh Git identity.
"""
from pathlib import Path
import hashlib
import json
import re
import shutil
import runpy

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / "out/android/combined-go"

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

offline = ROOT / "out/android/offline"
import_receipt = offline / "import-apk-receipt.json"
if not import_receipt.exists():
    import_receipt = offline / "import-go-receipt.json"
imported = json.loads(import_receipt.read_text(encoding="utf-8"))
for relative, digest in imported["files"].items():
    if relative.startswith("out/android/offline/upstream/") or relative in {
            "out/android/offline/go.mod", "out/android/offline/go.sum"}:
        candidate = ROOT / relative
        if candidate.is_symlink() or sha(candidate) != digest:
            raise RuntimeError("Offline seed differs from measured import: " + relative)
if DEST.exists():
    raise RuntimeError("Refusing to overwrite existing combined staging; preserve it and use a fresh workspace")
DEST.mkdir(parents=True)
SOURCES = DEST / "sources"
SOURCES.mkdir()

def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")

def copytree(source, target):
    if target.exists():
        raise RuntimeError("Refusing to overwrite staged source: " + str(target))
    shutil.copytree(source, target, ignore=shutil.ignore_patterns(
        ".git", ".env*", "*.pfx", "*.key", "*.pem", "*.jks", "*.keystore", "secrets", "__pycache__"))

def apply_patch(source, patch):
    # Exact contextual patch application, with no fuzzy matching or external Git.
    content = patch.read_text(encoding="utf-8").splitlines(keepends=True)
    i = 0
    while i < len(content):
        if not content[i].startswith("--- a/"):
            i += 1
            continue
        rel = content[i][6:].strip()
        i += 1
        if content[i].strip() != "+++ b/" + rel:
            raise RuntimeError("Unsupported patch rename")
        path = source / rel
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        i += 1
        offset = 0
        while i < len(content) and content[i].startswith("@@"):
            match = re.match(r"@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@", content[i])
            if not match:
                raise RuntimeError("Unsupported hunk")
            start = int(match.group(1)) - 1 + offset
            i += 1
            old, new = [], []
            while i < len(content) and not content[i].startswith(("@@", "diff --git", "--- a/")):
                line = content[i]
                if line.startswith(" "):
                    old.append(line[1:]); new.append(line[1:])
                elif line.startswith("-"):
                    old.append(line[1:])
                elif line.startswith("+"):
                    new.append(line[1:])
                elif line.startswith("\\"):
                    raise RuntimeError("Unsupported missing-newline hunk")
                else:
                    break
                i += 1
            if lines[start:start+len(old)] != old:
                # Some reviewed patches have approximate hunk numbers; still require
                # one and only one exact byte/context occurrence.
                candidates = [n for n in range(len(lines)-len(old)+1)
                              if lines[n:n+len(old)] == old]
                if len(candidates) != 1:
                    raise RuntimeError("Patch context mismatch " + str(path))
                start = candidates[0]
            lines[start:start+len(old)] = new
            offset += len(new)-len(old)
        write(path, "".join(lines))

wg = SOURCES / "wireguard-go"
awg = SOURCES / "amneziawg-go"
sing = SOURCES / "sing-box"
for name, path in [("wireguard-go", wg), ("amneziawg-go", awg), ("sing-box", sing)]:
    copytree(ROOT / "out/android/offline/upstream" / name, path)

handshake_accessor = '''package device

import "time"

// DevourHandshakeAgeSeconds exposes no configuration or peer identity. The
// timestamp is written only by the protocol's authenticated handshake path.
func (device *Device) DevourHandshakeAgeSeconds() int32 {
    device.peers.RLock()
    defer device.peers.RUnlock()
    newest := int64(0)
    for _, peer := range device.peers.keyMap {
        if stamp := peer.lastHandshakeNano.Load(); stamp > newest {
            newest = stamp
        }
    }
    if newest == 0 { return -1 }
    age := time.Since(time.Unix(0, newest)) / time.Second
    if age < 0 { return 0 }
    if age > 2147483647 { return 2147483647 }
    return int32(age)
}
'''
for name, path in [("wireguard", wg), ("amneziawg", awg)]:
    overlay = ROOT / ("android/" + name + "-go-fork/device")
    for file in overlay.glob("*.go"):
        shutil.copy2(file, path / "device" / file.name)
    write(path / "device/devour_handshake.go", handshake_accessor)

for patch in (ROOT / "mobile/sing-box-fork/patches").glob("*.patch"):
    apply_patch(sing, patch)
copytree(ROOT / "mobile/sing-box-fork/devourmobile", sing / "devourmobile")

# Keep three parsers/registries in distinct packages, so their helper names
# cannot collide. cgo exported C entry points retain their reviewed ABI.
for directory, files, package in [
    (ROOT / "android/wireguard-go-fork/libwg-go", ["api-android.go", "rbmh.go", "rbmh_test.go", "jni.c"], "wgapi"),
    (ROOT / "android/amneziawg-go-fork/libawg-go", ["api-android.go", "rbma.go", "rbma_test.go", "jni.c"], "awgapi"),
    (ROOT / "mobile/sing-box-fork/bridge", ["api.go"], "singapi"),
]:
    target = DEST / package
    target.mkdir()
    for name in files:
        data = (directory / name).read_text(encoding="utf-8")
        if name.endswith(".go"):
            data = data.replace("package main", "package " + package, 1)
            data = data.replace("func main() {}", "")
        write(target / name, data)
    if package == "singapi":
        shutil.copy2(ROOT / "android/sing-box-fork/jni.c", target / "jni.c")
    else:
        prefix = "rbwg" if package == "wgapi" else "rbawg"
        registry = "devourTunnelRegistry" if package == "wgapi" else "devourAmneziaTunnelRegistry"
        data = (target / "api-android.go").read_text(encoding="utf-8")
        if f"func {prefix}HandshakeAgeSeconds(" not in data:
            data += f'''
//export {prefix}HandshakeAgeSeconds
func {prefix}HandshakeAgeSeconds(handle C.int32_t) C.int32_t {{
    {registry}.Lock()
    defer {registry}.Unlock()
    tunnel := {registry}.handles[int32(handle)]
    if tunnel == nil || !tunnel.configured {{ return -1 }}
    return C.int32_t(tunnel.device.DevourHandshakeAgeSeconds())
}}
'''
        write(target / "api-android.go", data)
        cls = "DevourWireGuardNativeBridge" if package == "wgapi" else "DevourAmneziaWireGuardNativeBridge"
        data = (target / "jni.c").read_text(encoding="utf-8")
        if f"Java_app_devour_client_{cls}_nativeHandshakeAgeSeconds(" not in data:
            data += f'''
extern int32_t {prefix}HandshakeAgeSeconds(int32_t handle);
JNIEXPORT jint JNICALL
Java_app_devour_client_{cls}_nativeHandshakeAgeSeconds(
        JNIEnv *env, jclass type, jint handle)
{{
    (void)env; (void)type;
    return (jint){prefix}HandshakeAgeSeconds((int32_t)handle);
}}
'''
        write(target / "jni.c", data)

write(DEST / "main.go", '''package main
import (
    _ "app.devour.client/a1-go-engines/wgapi"
    _ "app.devour.client/a1-go-engines/awgapi"
    _ "app.devour.client/a1-go-engines/singapi"
)
func main() {}
''')
for name in ["go.mod", "go.sum"]:
    shutil.copy2(ROOT / "out/android/offline" / name, DEST / name)
# The APK's main module owns the runtime default (dependency directives do not).
# WG/AWG bind wildcard UDP sockets; disable MPTCP conservatively for the Android
# engine build without changing the measured offline seed or process environment.
module = (DEST / "go.mod").read_text(encoding="utf-8")
write(DEST / "go.mod", module + "\ngodebug multipathtcp=0\n")
runpy.run_path(str(ROOT / "scripts/android/augment-combined-go.py"), run_name="__main__")

# Numeric traffic extensions preserve A3 behavior; A4 overlays add the shared
# TUN, standby/probe, and android.8 reserve address map from maintained sources.
EXT = ROOT / "android/go-engines-fork"
for engine in ["wireguard-go", "amneziawg-go"]:
    for name in ["traffic_statistics.go", "traffic_statistics_test.go"]:
        shutil.copy2(EXT / name, DEST / "sources" / engine / "device" / ("devour_" + name))
template = (EXT / "traffic-api.go.template").read_text(encoding="utf-8")
for package, prefix, registry in [
    ("wgapi", "rbwg", "devourTunnelRegistry"),
    ("awgapi", "rbawg", "devourAmneziaTunnelRegistry")]:
    write(DEST / package / "traffic-android.go", template.replace("@PACKAGE@", package).replace("@PREFIX@", prefix).replace("@REGISTRY@", registry))
(DEST / "trafficjni").mkdir()
shutil.copy2(EXT / "traffic-jni.c", DEST / "trafficjni/traffic-jni.c")
write(DEST / "trafficjni/traffic.go", 'package trafficjni\nimport "C"\n')
main = (DEST / "main.go").read_text(encoding="utf-8")
write(DEST / "main.go", main.replace('import (', 'import (\n    _ "app.devour.client/a1-go-engines/trafficjni"', 1))
for path in sorted((EXT / "a4").rglob("*")):
    if path.is_file() and not any(p in {".git", "secrets", "__pycache__"} for p in path.parts) and not path.name.startswith(".env") and path.suffix.lower() not in {".key", ".pem", ".pfx", ".jks", ".keystore"}:
        target = DEST / path.relative_to(EXT / "a4")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
import subprocess
subprocess.run([str(ROOT / "out/toolchains/go1.25.13-windows-amd64/runtime/go/bin/gofmt.exe"), "-w", str(DEST / "main.go"), str(DEST / "trafficjni/traffic.go"), str(DEST / "wgapi/traffic-android.go"), str(DEST / "awgapi/traffic-android.go")], check=True)
receipt = {"scope": "LIVE_FORKS_PLUS_HASHED_OFFLINE_UPSTREAM_NO_GIT_NO_NETWORK",
           "offlineImport": import_receipt.relative_to(ROOT).as_posix(),
           "offlineImportSha256": sha(import_receipt),
           "sources": {}}
for folder in ["android/wireguard-go-fork", "android/amneziawg-go-fork", "android/sing-box-fork", "mobile/sing-box-fork", "android/go-engines-fork"]:
    for path in sorted((ROOT / folder).rglob("*")):
        if path.is_file() and not any(p in {".git", "secrets", "__pycache__"} for p in path.parts) and not path.name.startswith(".env") and path.suffix.lower() not in {".key", ".pem", ".pfx", ".jks", ".keystore"}:
            receipt["sources"][path.relative_to(ROOT).as_posix()] = sha(path)
for name in ["stage-combined-go.py", "augment-combined-go.py", "build-combined-go.ps1",
             "record-combined-go-provenance.py", "device_test.go.template", "fd_test.go.template"]:
    path = ROOT / "scripts/android" / name
    receipt["sources"][path.relative_to(ROOT).as_posix()] = sha(path)
write(DEST / "base-receipt.json", json.dumps(receipt, indent=2) + "\n")
print("Staged from live Android/mobile forks and offline upstream sources:", DEST)
