#!/usr/bin/env python3
"""L2 native Go engine stages; no Docker, agents, shell evaluation, or pin edits.

Invoke through build-linux-l2-engines.sh in the owned jammy chroot and through
the L1 detached runner. Host CPU/RAM/disk preflight and group STOP/CONT remain
the runner's responsibility. Each numbered stage builds one release pass with
fresh, isolated module/build caches. Only pass 1 also builds a non-packaged
openpgp audit twin. Successful caches are removed to bound ext4 growth.
"""

import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request


GO_METADATA_URL = "https://go.dev/dl/?mode=json&include=all"
EXCLUDED = ("core/internal/integration_tests/test.key",
            "app/internal/http/test.key", "vendor/github.com/subosito/gotenv/.env",
            "vendor/github.com/subosito/gotenv/.env.invalid")
RELEASE_EXCLUDED = EXCLUDED + (
    "vendor/github.com/go-viper/mapstructure/v2/.envrc",
    "vendor/github.com/libdns/porkbun/.env_template",
    "vendor/github.com/sagikazarmark/locafero/.envrc",
    "vendor/github.com/spf13/viper/.envrc",
)
SOURCE_SCOPE = "BUILD_INPUTS_EXCLUDING_SECRET_TEST_FIXTURES_V2_SANITIZED_L2"
HYSTERIA_MANAGED_SOURCE = Path("sources/hysteria/third_party/hysteria")
HYSTERIA_ROUTING_PATCH = "linux-agent-owned-routing.patch"
ENGINE_NAMES = {"hysteria": "hysteria", "xray": "xray", "awg": "amneziawg-go"}
BUNDLE_DIRS = {"hysteria": "hysteria2", "xray": "xray", "awg": "amneziawg"}


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def exact(path, expected_sha, expected_bytes=None):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("Expected regular file: " + str(path))
    actual = {"file": str(path), "bytes": path.stat().st_size, "sha256": digest(path)}
    if actual["sha256"] != expected_sha or (expected_bytes is not None and
                                             actual["bytes"] != int(expected_bytes)):
        raise RuntimeError("Exact file verification failed: " + json.dumps(actual))
    return actual


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def secret_like(name):
    parts = PurePosixPath(name).parts
    return any(part.lower() in ("secrets", ".env") or part.lower().startswith(".env.") for part in parts) or \
        PurePosixPath(name).suffix.lower() in (".key", ".pem", ".pfx", ".p12")


def source_tree(root, exclusions=()):
    root = Path(root)
    lines = [name + "\tEXCLUDED_TEST_FIXTURE\n" for name in exclusions]
    for base, dirs, files in os.walk(str(root), followlinks=False):
        for name in dirs + files:
            path = Path(base) / name
            if path.is_symlink():
                raise RuntimeError("Symlink in source tree: " + str(path))
        for name in files:
            path = Path(base) / name
            relative = path.relative_to(root).as_posix()
            if relative in exclusions:
                continue
            if secret_like(relative):
                raise RuntimeError("Refusing secret-like source path: " + relative)
            if not relative.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in relative):
                raise RuntimeError("Source digest requires printable ASCII paths")
            lines.append("{}\t{}\t{}\n".format(relative, path.stat().st_size, digest(path)))
    text = "".join(sorted(lines))
    return {"files": len(lines), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}, text


def pins_from(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    pins = dict(re.findall(r'set\((DEVOUR_[A-Z0-9_]+)\s+"([^"\r\n]*)"\s*\)', text))
    for _ in range(5):
        pins = {key: re.sub(r"\$\{([^}]+)\}", lambda m: pins[m.group(1)], value)
                for key, value in pins.items()}
    return pins


def verify_snapshot_inputs(source, prefix, snapshot_manifest):
    """Bind sanitized Hysteria inputs to the fast snapshot, without fixtures."""
    snapshot_manifest = Path(snapshot_manifest)
    expected = {}
    for line in snapshot_manifest.read_text(encoding="utf-8-sig").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64})  (.+)", line)
        if not match:
            raise RuntimeError("Invalid original snapshot checksum record")
        relative = match.group(2).replace("\\", "/")
        if relative.startswith(prefix + "/"):
            name = relative[len(prefix) + 1:]
            if secret_like(name):
                raise RuntimeError("Snapshot manifest unexpectedly includes forbidden Hysteria fixture")
            expected[name] = match.group(1).lower()
    actual = {path.relative_to(source / prefix).as_posix(): path
              for path in (source / prefix).rglob("*") if path.is_file()}
    if not expected or set(expected) != set(actual):
        raise RuntimeError("Hysteria file set differs from original sanitized snapshot")
    for name, sha256 in expected.items():
        exact(actual[name], sha256)
    return {"file": str(snapshot_manifest), "sha256": digest(snapshot_manifest), "verifiedFiles": len(expected)}


def fetch(url, path, sha=None, size=None, offline=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise RuntimeError("Refusing symlink download target: " + str(path))
    if not path.exists():
        if offline:
            raise RuntimeError("Missing offline build input: " + str(path))
        temporary = path.with_name(path.name + ".download")
        request = urllib.request.Request(url, headers={"User-Agent": "Devour-L2-build-receipts/1"})
        with urllib.request.urlopen(request, timeout=120) as response, temporary.open("wb") as target:
            if not response.geturl().startswith("https://"):
                raise RuntimeError("Refusing non-HTTPS download redirect")
            shutil.copyfileobj(response, target)
        temporary.replace(path)
    if sha is not None:
        return exact(path, sha, size)
    return {"file": str(path), "bytes": path.stat().st_size, "sha256": digest(path)}


def extract_archive(archive, target):
    """Extract only safe regular source files, stripping one archive root."""
    target = Path(target)
    if target.exists():
        raise RuntimeError("Refusing to overlay extracted source/toolchain: " + str(target))
    temporary = target.with_name(target.name + ".extracting")
    if temporary.exists():
        raise RuntimeError("Interrupted extraction needs inspection: " + str(temporary))
    temporary.mkdir(parents=True)
    skipped = []
    with tarfile.open(str(archive), "r:gz") as bundle:
        for member in bundle:
            raw = PurePosixPath(member.name)
            if raw.is_absolute() or ".." in raw.parts:
                raise RuntimeError("Unsafe archive path")
            parts = raw.parts[1:]
            if not parts:
                continue
            relative = PurePosixPath(*parts).as_posix()
            if secret_like(relative):
                skipped.append(relative)
                continue
            output = temporary.joinpath(*parts)
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                output.parent.mkdir(parents=True, exist_ok=True)
                with bundle.extractfile(member) as source, output.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
                output.chmod(member.mode & 0o755)
            else:
                raise RuntimeError("Unsupported archive member (no links/devices): " + relative)
    temporary.replace(target)
    return skipped


def verify_archive_source(archive, target, overlays=None):
    expected = {}
    with tarfile.open(str(archive), "r:gz") as bundle:
        for member in bundle:
            if not member.isfile():
                continue
            relative = PurePosixPath(*PurePosixPath(member.name).parts[1:]).as_posix()
            if secret_like(relative):
                continue
            with bundle.extractfile(member) as stream:
                sha256 = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    sha256.update(block)
                expected[relative] = sha256.hexdigest()
    expected.update(overlays or {})
    actual = {path.relative_to(target).as_posix(): path for path in target.rglob("*") if path.is_file()}
    if set(actual) != set(expected):
        raise RuntimeError("Extracted engine file set differs from pinned archive")
    for relative, sha256 in expected.items():
        exact(actual[relative], sha256)


def run(command, output, env=None, cwd=None, allow_failure=False, timeout=None):
    print("RUN " + json.dumps([str(part) for part in command]), flush=True)
    with Path(output).open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(part) for part in command], cwd=cwd, env=env,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
    if result.returncode and not allow_failure:
        raise RuntimeError("Command exited {} (see {})".format(result.returncode, output))
    return result.returncode


def prepare_hysteria_source(source, root, pins, snapshot_manifest, security_archives=None):
    directory = pins["DEVOUR_HYSTERIA_WINDOWS_SOURCE_DIRECTORY"]
    original = source / directory
    release = security_archives is not None
    exclusions = RELEASE_EXCLUDED if release else EXCLUDED
    pin = "DEVOUR_HYSTERIA_LINUX_RELEASE" if release else "DEVOUR_HYSTERIA_LINUX_MANAGED"
    original_tree, _ = source_tree(original, exclusions)
    if original_tree != {"files": 3292, "sha256": pins[pin + "_BASE_SHA256"]}:
        raise RuntimeError("Managed Hysteria requires the exact reviewed base source")
    snapshot = verify_snapshot_inputs(source, directory, snapshot_manifest)
    if release and snapshot["sha256"] != pins[pin + "_SNAPSHOT_SHA256"]:
        raise RuntimeError("Linux Hysteria release snapshot inventory differs from its pin")
    patch = exact(source / "packaging/hysteria-linux-routing" / HYSTERIA_ROUTING_PATCH,
                  pins["DEVOUR_HYSTERIA_LINUX_MANAGED_PATCH_SHA256"])
    staged = root / HYSTERIA_MANAGED_SOURCE
    if security_archives is not None:
        staged = root / "routing-base" / HYSTERIA_MANAGED_SOURCE
    expected = {"files": 3292, "sha256": pins[pin + "_SOURCE_SHA256"]}
    if not staged.exists():
        temporary = staged.with_name(staged.name + ".staging")
        if temporary.exists():
            raise RuntimeError("Interrupted Hysteria stage needs inspection: " + str(temporary))
        temporary.mkdir(parents=True)

        def ignore_fixtures(current, names):
            return [name for name in names
                    if (Path(current) / name).relative_to(original).as_posix() in exclusions]

        shutil.copytree(original, temporary, ignore=ignore_fixtures, dirs_exist_ok=True)
        run(["/usr/bin/patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", patch["file"]],
            root / "receipts/hysteria-agent-routing-patch.log", cwd=temporary)
        if source_tree(temporary, exclusions)[0] != expected:
            raise RuntimeError("Applied routing overlay does not match the managed source pin")
        temporary.replace(staged)
    tree, manifest = source_tree(staged, exclusions)
    if tree != expected:
        raise RuntimeError("Staged Hysteria no longer matches the managed source pin")
    dependency = source / "packaging/hysteria-v2.12.1-security" / pins["DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH"]
    result = {"hysteriaAgentRoutingPatch": patch,
              "hysteriaOverlay": exact(dependency, pins["DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_SHA256"],
                                       pins["DEVOUR_HYSTERIA_WINDOWS_DEPENDENCY_PATCH_BYTES"])}
    if security_archives is not None:
        record = source / "packaging/hysteria-v2.12.1-security/linux-go-1.26.12-dependencies.json"
        result["hysteriaSecurityDependencies"] = exact(
            record, pins["DEVOUR_HYSTERIA_LINUX_SECURITY_DEPENDENCIES_SHA256"],
            pins["DEVOUR_HYSTERIA_LINUX_SECURITY_DEPENDENCIES_BYTES"])
        target = root / HYSTERIA_MANAGED_SOURCE
        if not target.exists():
            stage = runpy.run_path(str(source / "scripts/prepare-linux-hysteria-security-deps.py"))
            stage["stage_dependencies"](staged, target, security_archives,
                                       root / "toolchains" / pins["DEVOUR_LINUX_GO_RELEASE_VERSION"] / "bin/go",
                                       record)
        tree, manifest = source_tree(target, exclusions)
        if tree != {"files": int(pins["DEVOUR_HYSTERIA_LINUX_MANAGED_AMD64_SOURCE_FILES"]),
                    "sha256": pins["DEVOUR_HYSTERIA_LINUX_MANAGED_AMD64_SOURCE_SHA256"]}:
            raise RuntimeError("Linux Hysteria dependency stage differs from reviewed source")
    (root / "receipts/hysteria-source-tree.tsv").write_text(manifest, encoding="utf-8")
    result["hysteriaSource"] = dict(tree, scope=SOURCE_SCOPE, snapshot=snapshot)
    return result


def prepare_hysteria_only(source, root, pins, snapshot_manifest, reuse, architecture):
    previous = json.loads((reuse / "receipts/prepare.json").read_text(encoding="utf-8"))
    version = "go" + pins["DEVOUR_HYSTERIA_GO_VERSION"]
    toolchain = previous["toolchains"][version]
    exact(toolchain["archive"]["file"], pins["DEVOUR_LINUX_GO_1266_ARCHIVE_SHA256"],
          toolchain["published"]["size"])
    exact(Path(toolchain["goRoot"]) / "bin/go", pins["DEVOUR_LINUX_GO_1266_GO_SHA256"])
    archive_name = pins["DEVOUR_HYSTERIA_SOURCE_ARCHIVE"]
    upstream = reuse / "downloads" / archive_name
    exact(upstream, pins["DEVOUR_HYSTERIA_SOURCE_ARCHIVE_SHA256"],
          pins["DEVOUR_HYSTERIA_SOURCE_ARCHIVE_BYTES"])
    downloads = root / "downloads"
    downloads.mkdir(exist_ok=True)
    target = downloads / archive_name
    if not target.exists():
        with upstream.open("rb") as artifact, target.open("xb") as destination:
            shutil.copyfileobj(artifact, destination)
    exact(target, pins["DEVOUR_HYSTERIA_SOURCE_ARCHIVE_SHA256"],
          pins["DEVOUR_HYSTERIA_SOURCE_ARCHIVE_BYTES"])
    result = {"utc": utc(), "toolchains": {version: toolchain},
              "hysteriaArchitecture": architecture,
              "pinsSha256": digest(source / "cmake/ProtocolEnginePins.cmake")}
    result.update(prepare_hysteria_source(source, root, pins, snapshot_manifest))
    write_json(root / "receipts/prepare.json", result)


def prepare(source, root, pins, snapshot_manifest, module_cache=None, security_archives=None):
    offline = module_cache is not None
    downloads = root / "downloads"
    metadata_path = downloads / "go-downloads.json"
    metadata_receipt = fetch(GO_METADATA_URL, metadata_path, offline=offline)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    result = {"utc": utc(), "actualBuildMode": "OFFICIAL_GO_ARCHIVE_NO_DOCKER",
              "metadataUrl": GO_METADATA_URL, "metadata": metadata_receipt, "toolchains": {}}
    versions = {"hysteria": "go" + pins["DEVOUR_HYSTERIA_GO_VERSION"],
                "xray": "go" + pins["DEVOUR_XRAY_GO_VERSION"],
                "awg": pins["DEVOUR_AMNEZIAWG_GO_TOOLCHAIN_VERSION"]}
    if offline:
        versions = dict.fromkeys(versions, pins["DEVOUR_LINUX_GO_RELEASE_VERSION"])
        result["moduleDownloadCache"] = str(module_cache / "cache/download")
        if not Path(result["moduleDownloadCache"]).is_dir():
            raise RuntimeError("Missing prefetched Go module download cache")
    result["engineGoVersions"] = versions
    for version in sorted(set(versions.values())):
        entries = [item for release in metadata if release["version"] == version
                   for item in release["files"] if item.get("os") == "linux" and
                   item.get("arch") == "amd64" and item.get("kind") == "archive"]
        if len(entries) != 1 or not re.fullmatch(r"[0-9a-f]{64}", entries[0]["sha256"]):
            raise RuntimeError("Official metadata has no unambiguous pinned archive: " + version)
        item = entries[0]
        if item["filename"] != version + ".linux-amd64.tar.gz":
            raise RuntimeError("Unexpected official toolchain filename")
        archive = downloads / item["filename"]
        archive_receipt = fetch("https://go.dev/dl/" + item["filename"], archive,
                                item["sha256"], item["size"], offline=offline)
        if offline:
            exact(archive, pins["DEVOUR_LINUX_GO_RELEASE_ARCHIVE_SHA256"],
                  pins["DEVOUR_LINUX_GO_RELEASE_ARCHIVE_BYTES"])
        toolchain = root / "toolchains" / version
        skipped = extract_archive(archive, toolchain) if not toolchain.exists() else None
        go = toolchain / "bin/go"
        if offline:
            exact(go, pins["DEVOUR_LINUX_GO_RELEASE_GO_SHA256"])
        version_log = root / "receipts" / (version + "-version.txt")
        run([go, "version"], version_log, env={"PATH": "/usr/bin:/bin", "GOENV": "off", "GOTOOLCHAIN": "local"})
        if version_log.read_text().strip() != "go version " + version + " linux/amd64":
            raise RuntimeError("Official extracted toolchain version mismatch")
        result["toolchains"][version] = {"archiveUrl": "https://go.dev/dl/" + item["filename"],
            "published": item, "archive": archive_receipt, "compilerSha256": digest(go),
            "goToolSha256": {name: digest(toolchain / "pkg/tool/linux_amd64" / name)
                             for name in ("compile", "link", "asm")},
            "goRoot": str(toolchain), "excludedSecretLikePaths": skipped,
            "metadataSha256": metadata_receipt["sha256"]}

    hysteria = source / pins["DEVOUR_HYSTERIA_WINDOWS_SOURCE_DIRECTORY"]
    result.update(prepare_hysteria_source(source, root, pins, snapshot_manifest, security_archives))

    specifications = (
        ("awg", "DEVOUR_AMNEZIAWG_GO", "https://github.com/amnezia-vpn/amneziawg-go/archive/refs/tags/" + pins["DEVOUR_AMNEZIAWG_GO_TAG"] + ".tar.gz"),
        ("xray", "DEVOUR_XRAY", "https://github.com/XTLS/Xray-core/archive/refs/tags/" + pins["DEVOUR_XRAY_TAG"] + ".tar.gz"),
        ("hysteria", "DEVOUR_HYSTERIA", "https://github.com/apernet/hysteria/archive/refs/tags/" + pins["DEVOUR_HYSTERIA_TAG"] + ".tar.gz"))
    for engine, prefix, url in specifications:
        archive = downloads / pins[prefix + "_SOURCE_ARCHIVE"]
        receipt = fetch(url, archive, pins[prefix + "_SOURCE_ARCHIVE_SHA256"],
                        pins[prefix + "_SOURCE_ARCHIVE_BYTES"], offline=offline)
        result[engine + "Archive"] = dict(receipt, url=url)
        if engine != "hysteria":
            target = root / "sources" / engine
            if not target.exists():
                result[engine + "ExcludedSecretLikePaths"] = extract_archive(archive, target)

    awg = root / "sources/awg"
    for name, suffix in (("LICENSE", "LICENSE"), ("go.mod", "MOD"), ("go.sum", "SUM")):
        key = "DEVOUR_AMNEZIAWG_GO_" + ("GO_" + suffix if suffix in ("MOD", "SUM") else suffix)
        # Canonical module pins are DEVOUR_AMNEZIAWG_GO_MOD/SUM (one GO).
        key = key.replace("_GO_GO_", "_GO_")
        if offline and suffix in ("MOD", "SUM"):
            reviewed = source / "packaging/amneziawg-linux-security" / name
            linux_pin = "DEVOUR_AMNEZIAWG_GO_LINUX_AMD64_" + suffix
            exact(reviewed, pins[linux_pin + "_SHA256"], pins[linux_pin + "_BYTES"])
            shutil.copyfile(reviewed, awg / name)
        else:
            exact(awg / name, pins[key + "_SHA256"], pins[key + "_BYTES"])
    xray = root / "sources/xray"
    overlay = source / "packaging/xray-v26.3.27-security"
    xray_overlay_pin = "DEVOUR_XRAY_OVERLAY_GO"
    if offline:
        overlay /= "linux"
        xray_overlay_pin = "DEVOUR_XRAY_LINUX_AMD64_OVERLAY_GO"
    for name, suffix in (("go.mod", "MOD"), ("go.sum", "SUM")):
        original = xray / name
        upstream_sha = pins["DEVOUR_XRAY_UPSTREAM_GO_" + suffix + "_SHA256"]
        reviewed_sha = pins[xray_overlay_pin + "_" + suffix + "_SHA256"]
        if digest(original) not in (upstream_sha, reviewed_sha):
            raise RuntimeError("Unexpected extracted Xray module lock: " + name)
        exact(overlay / name, reviewed_sha, pins[xray_overlay_pin + "_" + suffix + "_BYTES"])
        shutil.copyfile(overlay / name, original)
    for engine, path in (("awg", awg), ("xray", xray)):
        prefix = "DEVOUR_AMNEZIAWG_GO" if engine == "awg" else "DEVOUR_XRAY"
        overlays = None if engine == "awg" else {
            name: pins[xray_overlay_pin + "_" + suffix + "_SHA256"]
            for name, suffix in (("go.mod", "MOD"), ("go.sum", "SUM"))}
        if engine == "awg" and offline:
            overlays = {name: pins["DEVOUR_AMNEZIAWG_GO_LINUX_AMD64_" + suffix + "_SHA256"]
                        for name, suffix in (("go.mod", "MOD"), ("go.sum", "SUM"))}
        verify_archive_source(downloads / pins[prefix + "_SOURCE_ARCHIVE"], path, overlays)
        tree, manifest = source_tree(path)
        result[engine + "Source"] = tree
        (root / ("receipts/" + engine + "-source-tree.tsv")).write_text(manifest, encoding="utf-8")
    exact(xray / "LICENSE", pins["DEVOUR_XRAY_LICENSE_SHA256"], pins["DEVOUR_XRAY_LICENSE_BYTES"])
    exact(hysteria / "LICENSE.md", pins["DEVOUR_HYSTERIA_LICENSE_SHA256"], pins["DEVOUR_HYSTERIA_LICENSE_BYTES"])
    release = "https://github.com/XTLS/Xray-core/releases/download/" + pins["DEVOUR_XRAY_TAG"] + "/"
    archive_name = pins["DEVOUR_XRAY_LINUX_AMD64_ARCHIVE"]
    fetch(release + archive_name, downloads / archive_name,
          pins["DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_SHA256"], pins["DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_BYTES"],
          offline=offline)
    fetch(release + archive_name + ".dgst", downloads / (archive_name + ".dgst"),
          pins["DEVOUR_XRAY_LINUX_AMD64_DIGEST_SHA256"], pins["DEVOUR_XRAY_LINUX_AMD64_DIGEST_BYTES"],
          offline=offline)
    if "SHA2-256= " + pins["DEVOUR_XRAY_LINUX_AMD64_ARCHIVE_SHA256"] not in \
       (downloads / (archive_name + ".dgst")).read_text():
        raise RuntimeError("Xray published digest does not cover archive pin")
    result["pinsSha256"] = digest(source / "cmake/ProtocolEnginePins.cmake")
    write_json(root / "receipts/prepare.json", result)


def flags(engine, audit=False, architecture="amd64", go_version="go1.26.6"):
    common = ["-trimpath", "-buildvcs=false"]
    if engine == "hysteria":
        base = "github.com/apernet/hysteria/app/v2/cmd."
        values = {"appVersion": "v2.12.1", "appDate": "2026-08-09T01:58:23Z",
                  "appType": "release", "appToolchain": go_version + " linux/" + architecture,
                  "appCommit": "14e9fff1d972ab0187ac7fcf75b9514dc8664065",
                  "libVersion": "v0.61.1-0.20260806010916-184d081eef3e",
                  "appPlatform": "linux", "appArch": architecture}
        metadata = " ".join("-X " + ("'{}{}={}'" if " " in value else "{}{}={}").format(base, key, value)
                            for key, value in values.items())
        return ["-mod=vendor"] + common + (["-gcflags=all=-l=4"] if audit else []) + \
            ["-ldflags=" + metadata + (" -buildid=" if audit else " -s -w -buildid=")], "./app"
    if engine == "xray":
        return ["-mod=readonly"] + common + ["-gcflags=all=-l=4",
            "-ldflags=-X github.com/xtls/xray-core/core.build=d2758a0" +
            (" -buildid=" if audit else " -s -w -buildid=")], "./main"
    return ["-mod=readonly"] + common + (["-gcflags=all=-l=4"] if audit else []) + \
        ["-ldflags=-buildid="], "."


def engine_go_version(prepared, pins, engine):
    if "engineGoVersions" in prepared:
        return prepared["engineGoVersions"][engine]
    return (pins["DEVOUR_AMNEZIAWG_GO_TOOLCHAIN_VERSION"] if engine == "awg"
            else "go" + pins["DEVOUR_" + engine.upper() + "_GO_VERSION"])


def executable_pin(prepared, engine):
    if engine == "hysteria":
        architecture = prepared.get("hysteriaArchitecture", "amd64")
        return "DEVOUR_HYSTERIA_LINUX_MANAGED_" + architecture.upper()
    prefix = "DEVOUR_XRAY" if engine == "xray" else "DEVOUR_AMNEZIAWG_GO"
    pin = prefix + "_LINUX_AMD64"
    if "moduleDownloadCache" in prepared:
        pin += "_SECURITY"
    return pin + "_EXECUTABLE" if engine == "xray" else pin


def build(source, root, pins, stage, jobs):
    engine, number = stage.split("-")
    prepared = json.loads((root / "receipts/prepare.json").read_text())
    if "moduleDownloadCache" not in prepared and datetime.datetime.now(datetime.timezone.utc).time() >= datetime.time(12, 15):
        raise RuntimeError("No new heavy L2 acquisition stage after 12:15Z")
    if digest(source / "cmake/ProtocolEnginePins.cmake") != prepared["pinsSha256"]:
        raise RuntimeError("Engine pins changed after prepare")
    architecture = prepared.get("hysteriaArchitecture", "amd64") if engine == "hysteria" else "amd64"
    machine, architecture_variable, architecture_version = {
        "amd64": (62, "GOAMD64", "v1"),
        "arm64": (183, "GOARM64", "v8.0"),
    }[architecture]
    version = engine_go_version(prepared, pins, engine)
    toolchain = prepared["toolchains"][version]
    go_root = Path(toolchain["goRoot"])
    go = go_root / "bin/go"
    exact(go, toolchain["compilerSha256"])
    for name, sha256 in toolchain["goToolSha256"].items():
        exact(go_root / "pkg/tool/linux_amd64" / name, sha256)
    src = root / HYSTERIA_MANAGED_SOURCE if engine == "hysteria" else root / "sources" / engine
    exclusions = ()
    if engine == "hysteria":
        exclusions = RELEASE_EXCLUDED if "hysteriaSecurityDependencies" in prepared else EXCLUDED
    source_receipt, _ = source_tree(src, exclusions)
    if source_receipt["sha256"] != prepared[engine + "Source"]["sha256"]:
        raise RuntimeError("Engine source changed after prepare")
    if engine == "awg":
        # --version is safe only because this exact verified source returns
        # before warning(), interface parsing and tun.CreateTUN. Recheck the
        # source guard before executing the newly built binary.
        main_go = (src / "main.go").read_text(encoding="utf-8")
        if not re.search(r'func main\(\)\s*\{\s*if len\(os.Args\) == 2 && os.Args\[1\] == "--version"\s*\{[^}]*return\s*\}', main_go):
            raise RuntimeError("Pinned AWG source lacks the reviewed safe --version early return")
    work = root / "runs" / stage
    cache = root / "caches" / stage
    if work.exists() or cache.exists():
        raise RuntimeError("Stage already exists; inspect before an explicit rerun: " + stage)
    work.mkdir(parents=True)
    for name in ("mod", "build", "tmp", "gopath"):
        (cache / name).mkdir(parents=True)
    if engine != "hysteria" and "moduleDownloadCache" in prepared:
        shutil.copytree(prepared["moduleDownloadCache"], cache / "mod/cache/download")
    env = {"PATH": str(go_root / "bin") + ":/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "GOENV": "off", "GOTOOLCHAIN": "local", "GOROOT": str(go_root), "CGO_ENABLED": "0",
           "GOOS": "linux", "GOARCH": architecture, architecture_variable: architecture_version,
           "GOMAXPROCS": str(jobs),
           "GOFLAGS": "-p=" + str(jobs), "GOPATH": str(cache / "gopath"),
           "GOCACHE": str(cache / "build"), "GOMODCACHE": str(cache / "mod"), "TMPDIR": str(cache / "tmp"),
           "GOWORK": str(src / "go.work") if engine == "hysteria" else "off",
           "GOPROXY": "off" if engine == "hysteria" or "moduleDownloadCache" in prepared
           else "https://proxy.golang.org",
           "GOSUMDB": "sum.golang.org", "GOEXPERIMENT": "", "GODEBUG": ""}
    receipt = {"utcStarted": utc(), "stage": stage, "source": source_receipt,
               "actualBuildMode": "OFFICIAL_GO_ARCHIVE_NO_DOCKER", "toolchain": toolchain,
               "environment": env, "parallelism": jobs, "independentCaches": True,
               "reproducibilityVerified": False}
    write_json(work / "receipt.json", receipt)
    run([go, "env", "-json"], work / "go-env.json", env, src)
    arguments, target = flags(engine, architecture=architecture, go_version=version)
    artifact = work / ENGINE_NAMES[engine]
    receipt["releaseCommand"] = [str(go), "build"] + arguments + ["-o", str(artifact), target]
    run(receipt["releaseCommand"], work / "build.log", env, src)
    with artifact.open("rb") as stream:
        header = stream.read(20)
    if len(header) != 20 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != machine:
        raise RuntimeError("Expected little-endian Linux ELF64 for " + architecture)
    receipt["artifact"] = {"file": str(artifact), "bytes": artifact.stat().st_size, "sha256": digest(artifact)}
    key = executable_pin(prepared, engine)
    receipt["historicalPin"] = {"bytes": int(pins[key + "_BYTES"]), "sha256": pins[key + "_SHA256"]}
    receipt["historicalPinMatches"] = all(receipt["artifact"][k] == receipt["historicalPin"][k] for k in ("bytes", "sha256"))
    write_json(work / "receipt.json", receipt)
    write_json(work / "pin-comparison.json", {
        "expected": receipt["historicalPin"], "actual": receipt["artifact"],
        "matches": receipt["historicalPinMatches"], "actualToolchain": toolchain,
        "actualFlags": arguments, "source": source_receipt,
        "cause": "MATCH" if receipt["historicalPinMatches"] else
                 "NOT_YET_DIAGNOSED_COMPARE_RAW_GO_BUILD_METADATA_FLAGS_MODULE_SUMS_AND_SECOND_PASS",
        "pinChanged": False})
    run([go, "version", "-m", artifact], work / "go-version-m.txt", env, src)
    build_metadata = (work / "go-version-m.txt").read_text()
    if version not in build_metadata.splitlines()[0]:
        raise RuntimeError("Embedded Go version differs from verified toolchain")
    if engine == "hysteria":
        settings = ("GOOS=linux", "GOARCH=" + architecture, architecture_variable + "=" + architecture_version)
        if not all("\tbuild\t" + value in build_metadata for value in settings):
            raise RuntimeError("Embedded Hysteria build target differs from the reviewed target")
        dependencies = {"github.com/klauspost/compress": pins["DEVOUR_HYSTERIA_COMPRESS_VERSION"],
                        "golang.org/x/crypto": pins["DEVOUR_HYSTERIA_WINDOWS_CRYPTO_VERSION"],
                        "golang.org/x/text": pins["DEVOUR_HYSTERIA_WINDOWS_TEXT_VERSION"]}
        if "hysteriaSecurityDependencies" in prepared:
            dependencies = hysteria_security_modules(prepared)
        for module, expected in dependencies.items():
            if not re.search(r"(?m)^\s*dep\s+" + re.escape(module) + r"\s+" + re.escape(expected) + r"\s", build_metadata):
                raise RuntimeError("Embedded Hysteria dependency version differs: " + module)
    run([go, "tool", "buildid", artifact], work / "go-buildid.txt", env, src)
    if (work / "go-buildid.txt").read_text().strip():
        raise RuntimeError("Expected empty Go build ID")
    run(["readelf", "--wide", "-h", "-l", "-d", "--version-info", artifact], work / "elf.txt", env)
    if "INTERP" in (work / "elf.txt").read_text():
        raise RuntimeError("CGO-disabled engine unexpectedly has an ELF interpreter")
    if architecture == "arm64":
        receipt["versionVerification"] = "CROSS_TARGET_BUILD_METADATA"
    else:
        version_arg = "--version" if engine == "awg" else "version"
        run([artifact, version_arg], work / "version.txt", env, allow_failure=False, timeout=20)
        version_text = (work / "version.txt").read_text()
        if engine == "hysteria":
            if ("v" + pins["DEVOUR_HYSTERIA_VERSION"] not in version_text or
                    pins["DEVOUR_HYSTERIA_COMMIT"] not in version_text or
                    version + " linux/amd64" not in version_text):
                raise RuntimeError("Hysteria fixed version/commit/platform metadata mismatch")
            receipt["versionVerification"] = "NATIVE_EXECUTION"
        if engine == "xray" and pins["DEVOUR_XRAY_VERSION"] not in version_text:
            raise RuntimeError("Xray runtime version differs from source pin")
    if engine != "hysteria":
        run([go, "mod", "verify"], work / "module-verify.txt", env, src)
        run([go, "list", "-mod=readonly", "-m", "-json", "all"], work / "modules.json-stream", env, src)
    if number == "1":
        audit_args, target = flags(engine, audit=True, architecture=architecture, go_version=version)
        twin = work / "audit-twin"
        receipt["auditCommand"] = [str(go), "build"] + audit_args + ["-o", str(twin), target]
        run(receipt["auditCommand"], work / "audit-build.log", env, src)
        run([go, "tool", "nm", twin], work / "audit-nm.txt", env)
        if "golang.org/x/crypto/openpgp" in (work / "audit-nm.txt").read_text():
            raise RuntimeError("Forbidden reachable openpgp symbol")
        receipt["symbolAudit"] = {"result": "PASS", "goOpenPgpLinked": False,
                                  "twinSha256": digest(twin), "nmSha256": digest(work / "audit-nm.txt")}
        twin.unlink()  # Never package the audit twin; keep its hash and raw nm report.
    else:
        receipt["symbolAudit"] = {"result": "REFER_TO_IDENTICAL_SOURCE_PASS_1"}
    after, _ = source_tree(src, exclusions)
    if after != source_receipt:
        raise RuntimeError("Engine source/lock files changed during build")
    receipt["sourceAfterBuild"] = after
    receipt["utcFinished"] = utc()
    receipt["status"] = "BUILT_AND_AUDITED" if number == "1" else "BUILT"
    write_json(work / "receipt.json", receipt)
    # Only this invocation's cache, whose absolute path was constructed below
    # the owned root, is deleted. Artifacts and all diagnostic logs survive.
    if cache.resolve().parent != (root / "caches").resolve():
        raise RuntimeError("Cache cleanup escaped owned cache root")
    for base, dirs, files in os.walk(str(cache)):
        for name in files:
            path = Path(base) / name
            path.chmod(path.stat().st_mode | 0o200)  # Go module cache files are readonly.
        for name in dirs:
            path = Path(base) / name
            path.chmod(path.stat().st_mode | 0o700)
    shutil.rmtree(str(cache))
    print(json.dumps({"stage": stage, "artifact": receipt["artifact"],
                      "historicalPinMatches": receipt["historicalPinMatches"]}), flush=True)


def common_manifest(pins, prefix, contract, artifact, version, toolchain):
    return {"contract": contract, "version": pins[prefix + "_VERSION"], "tag": pins[prefix + "_TAG"],
        "sourceRepository": pins[prefix + "_REPOSITORY"], "sourceCommit": pins[prefix + "_COMMIT"],
        "sourceTree": pins[prefix + "_TREE"], "sourceArchive": pins[prefix + "_SOURCE_ARCHIVE"],
        "sourceArchiveBytes": int(pins[prefix + "_SOURCE_ARCHIVE_BYTES"]),
        "sourceArchiveSha256": pins[prefix + "_SOURCE_ARCHIVE_SHA256"],
        "goVersion": version, "goImage": pins[prefix + "_IMAGE" if prefix.endswith("_GO") else prefix + "_GO_IMAGE"],
        "goImageSha256": pins[prefix + "_IMAGE_SHA256" if prefix.endswith("_GO") else prefix + "_GO_IMAGE_SHA256"],
        "goImageRole": "HISTORICAL_RECIPE_REFERENCE_NOT_EXECUTED", "dockerExecuted": False,
        "actualBuildMode": "OFFICIAL_GO_ARCHIVE_NO_DOCKER", "actualToolchain": toolchain,
        "goOpenPgpLinked": False, "reproducibilityVerified": True, "buildCount": 2,
        "platform": "linux", "architecture": "amd64", "executable": Path(artifact["file"]).name,
        "executableBytes": artifact["bytes"], "executableSha256": artifact["sha256"],
        "processContainment": "SYSTEMD_CONTROL_GROUP_PDEATHSIG_PROCESS_GROUP",
        "routingPolicy": "MARKED_SOCKET_NETLINK_RESOLVED_NFTABLES",
        "acceptance": "ENGINE_BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED"}


def hysteria_security_modules(prepared):
    record = prepared["hysteriaSecurityDependencies"]
    exact(record["file"], record["sha256"], record["bytes"])
    modules = json.loads(Path(record["file"]).read_text(encoding="utf-8"))["modules"]
    required = ("github.com/andybalholm/brotli", "github.com/klauspost/compress", "github.com/pion/dtls/v3",
                "golang.org/x/crypto", "golang.org/x/net", "golang.org/x/text")
    return {name: modules[name]["version"] for name in required}


def finalize(source, root, pins, hysteria_only=False):
    prepared = json.loads((root / "receipts/prepare.json").read_text())
    if digest(source / "cmake/ProtocolEnginePins.cmake") != prepared["pinsSha256"]:
        raise RuntimeError("Finalize receipts before applying any proposed engine pin update")
    summary = {"utc": utc(), "engines": {}, "status": "PASS"}
    for engine in (("hysteria",) if hysteria_only else ("hysteria", "xray", "awg")):
        first = json.loads((root / "runs" / (engine + "-1") / "receipt.json").read_text())
        second = json.loads((root / "runs" / (engine + "-2") / "receipt.json").read_text())
        version = engine_go_version(prepared, pins, engine)
        expected_source = prepared[engine + "Source"]
        for number, receipt in ((1, first), (2, second)):
            if receipt.get("stage") != engine + "-" + str(number) or \
               receipt.get("status") not in ("BUILT", "BUILT_AND_AUDITED") or \
               receipt.get("sourceAfterBuild") != receipt["source"] or \
               receipt["source"] != {key: expected_source[key] for key in ("files", "sha256")} or \
               receipt["toolchain"] != prepared["toolchains"][version]:
                raise RuntimeError("Incomplete or misbound build-pass receipt")
            exact(receipt["artifact"]["file"], receipt["artifact"]["sha256"], receipt["artifact"]["bytes"])
        if first["artifact"]["sha256"] != second["artifact"]["sha256"] or first["source"] != second["source"] or \
           first["symbolAudit"].get("result") != "PASS":
            raise RuntimeError("Reproducibility/symbol audit failed for " + engine)
        entry = {"reproducibilityVerified": True, "artifact": first["artifact"],
                 "historicalPinMatches": first["historicalPinMatches"]}
        architecture = prepared.get("hysteriaArchitecture", "amd64")
        key = executable_pin(prepared, engine)
        entry["historicalPinMatches"] = first["artifact"]["sha256"] == pins[key + "_SHA256"] and \
            first["artifact"]["bytes"] == int(pins[key + "_BYTES"])
        summary["engines"][engine] = entry
        if not entry["historicalPinMatches"]:
            # Keep the measured evidence for a separately reviewed pin update.
            entry["status"] = "PIN_MISMATCH_REQUIRES_DIAGNOSIS"
            summary["status"] = "PARTIAL"
            continue
        bundle = root / BUNDLE_DIRS[engine]
        if bundle.exists():
            raise RuntimeError("Refusing to overlay existing finalized bundle: " + str(bundle))
        bundle.mkdir()
        shutil.copy2(first["artifact"]["file"], bundle / ENGINE_NAMES[engine])
        prefix = "DEVOUR_AMNEZIAWG_GO" if engine == "awg" else "DEVOUR_" + engine.upper()
        contract = {"hysteria": "RHY2L004", "xray": "RXRL0002", "awg": "RAWGL001"}[engine]
        manifest = common_manifest(pins, prefix, contract, first["artifact"], version, prepared["toolchains"][version])
        manifest["reproducibilityReceipts"] = ["build-pass-1.json", "build-pass-2.json"]
        for number, receipt in ((1, first), (2, second)):
            write_json(bundle / ("build-pass-" + str(number) + ".json"), receipt)
        shutil.copy2(root / "downloads" / pins[prefix + "_SOURCE_ARCHIVE"], bundle)
        if engine == "awg":
            manifest.update(signature="SOURCE_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD",
                buildFlags="CGO_ENABLED=0 GOOS=linux -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid=",
                configTransport="ROOT_OWNED_UNIX_UAPI_NO_SHELL", license="MIT", licenseFile="LICENSE")
            for filename, suffix in (("LICENSE", "LICENSE"), ("go.mod", "MOD"), ("go.sum", "SUM")):
                shutil.copy2(root / "sources/awg" / filename, bundle)
                field = {"LICENSE": "license", "MOD": "goMod", "SUM": "goSum"}[suffix]
                pin = prefix + ("_LINUX_AMD64" if suffix != "LICENSE" and "moduleDownloadCache" in prepared else "")
                manifest[field + "Bytes"] = int(pins[pin + "_" + suffix + "_BYTES"])
                manifest[field + "Sha256"] = pins[pin + "_" + suffix + "_SHA256"]
                if field != "license":
                    manifest[field] = filename
        elif engine == "xray":
            manifest.update(signature="SOURCE_OVERLAY_AND_TOOLCHAIN_DIGEST_PINNED_REPRODUCIBLE_BUILD",
                buildFlags="CGO_ENABLED=0 -mod=readonly -trimpath -buildvcs=false -gcflags=all=-l=4 -ldflags=-X_core.build_COMMIT_-s_-w_-buildid=",
                configTransport="SEALED_MEMFD_PROC_FD_3", license=pins[prefix + "_LICENSE"], licenseFile="xray-license.txt",
                upstreamGoModSha256=pins[prefix + "_UPSTREAM_GO_MOD_SHA256"], upstreamGoSumSha256=pins[prefix + "_UPSTREAM_GO_SUM_SHA256"])
            shutil.copy2(root / "sources/xray/LICENSE", bundle / "xray-license.txt")
            for filename, suffix, field in (("go.mod", "MOD", "goMod"), ("go.sum", "SUM", "goSum")):
                shutil.copy2(root / "sources/xray" / filename, bundle)
                pin = prefix + ("_LINUX_AMD64" if "moduleDownloadCache" in prepared else "") + "_OVERLAY_GO_" + suffix
                manifest.update({field: filename, field + "Bytes": int(pins[pin + "_BYTES"]),
                                 field + "Sha256": pins[pin + "_SHA256"]})
            archive = pins[prefix + "_LINUX_AMD64_ARCHIVE"]
            for filename in (archive, archive + ".dgst"):
                shutil.copy2(root / "downloads" / filename, bundle)
            for suffix, field, filename in (("ARCHIVE", "archive", archive), ("DIGEST", "digest", archive + ".dgst")):
                manifest.update({field: filename, field + "Bytes": int(pins[prefix + "_LINUX_AMD64_" + suffix + "_BYTES"]),
                                 field + "Sha256": pins[prefix + "_LINUX_AMD64_" + suffix + "_SHA256"]})
        else:
            routing_patch = prepared["hysteriaAgentRoutingPatch"]
            exact(routing_patch["file"], pins["DEVOUR_HYSTERIA_LINUX_MANAGED_PATCH_SHA256"],
                  routing_patch["bytes"])
            manifest.update(signature="VENDORED_SOURCE_AND_OFFICIAL_GO_ARCHIVE_PINNED_REPRODUCIBLE_BUILD",
                buildFlags="CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off -mod=vendor -trimpath -buildvcs=false -ldflags=PINNED_METADATA_-s_-w_-buildid=",
                configTransport="SEALED_MEMFD_PROC_FD_3", license="MIT", licenseFile="hysteria-license.md",
                routingPolicy="AGENT_OWNED_ROUTES_RULES_AND_DNS",
                architecture=architecture,
                agentRoutingPatch=HYSTERIA_ROUTING_PATCH,
                agentRoutingPatchBytes=routing_patch["bytes"],
                agentRoutingPatchSha256=routing_patch["sha256"],
                sourceDirectory=pins[prefix + "_WINDOWS_SOURCE_DIRECTORY"],
                sourceTreeDigest=prepared["hysteriaSource"]["sha256"], sourceTreeFiles=prepared["hysteriaSource"]["files"],
                sourceTreeDigestScope=SOURCE_SCOPE,
                sourceTreeExcludedFiles=list(RELEASE_EXCLUDED if "hysteriaSecurityDependencies" in prepared else EXCLUDED),
                snapshotInputManifest=prepared["hysteriaSource"]["snapshot"],
                dependencyPatch=pins[prefix + "_WINDOWS_DEPENDENCY_PATCH"],
                dependencyPatchBytes=int(pins[prefix + "_WINDOWS_DEPENDENCY_PATCH_BYTES"]),
                dependencyPatchSha256=pins[prefix + "_WINDOWS_DEPENDENCY_PATCH_SHA256"],
                dependencyCompressVersion=pins[prefix + "_COMPRESS_VERSION"],
                dependencyCryptoVersion=pins[prefix + "_WINDOWS_CRYPTO_VERSION"],
                dependencyTextVersion=pins[prefix + "_WINDOWS_TEXT_VERSION"])
            shutil.copy2(source / pins[prefix + "_WINDOWS_SOURCE_DIRECTORY"] / "LICENSE.md", bundle / "hysteria-license.md")
            shutil.copy2(prepared["hysteriaOverlay"]["file"], bundle)
            shutil.copy2(routing_patch["file"], bundle / HYSTERIA_ROUTING_PATCH)
            shutil.copy2(root / "receipts/hysteria-source-tree.tsv", bundle)
            if "hysteriaSecurityDependencies" in prepared:
                record = prepared["hysteriaSecurityDependencies"]
                name = Path(record["file"]).name
                modules = hysteria_security_modules(prepared)
                manifest.update(securityDependencies=name, securityDependenciesBytes=record["bytes"],
                                securityDependenciesSha256=record["sha256"],
                                dependencyBrotliVersion=modules["github.com/andybalholm/brotli"],
                                dependencyCompressVersion=modules["github.com/klauspost/compress"],
                                dependencyDtlsVersion=modules["github.com/pion/dtls/v3"],
                                dependencyCryptoVersion=modules["golang.org/x/crypto"],
                                dependencyNetVersion=modules["golang.org/x/net"],
                                dependencyTextVersion=modules["golang.org/x/text"])
                shutil.copy2(record["file"], bundle / name)
        if engine != "awg":
            manifest["licenseBytes"] = int(pins[prefix + "_LICENSE_BYTES"])
            manifest["licenseSha256"] = pins[prefix + "_LICENSE_SHA256"]
        name = "amneziawg-go.manifest.json" if engine == "awg" else engine + ".manifest.json"
        write_json(bundle / name, manifest)
        checksums = "".join(digest(path) + "  " + path.name + "\n" for path in sorted(bundle.iterdir()) if path.is_file())
        (bundle / "SHA256SUMS").write_text(checksums, encoding="utf-8")
        entry.update(status="BUNDLE_VERIFIED_NOT_LIVE_ACCEPTED", bundle=str(bundle), contract=contract)
    write_json(root / "receipts/finalize.json", summary)
    if summary["status"] != "PASS":
        raise RuntimeError("Engine pin mismatch; diagnostics retained; no pin changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "prepare-release", "prepare-hysteria", "hysteria-1", "hysteria-2",
                                         "xray-1", "xray-2", "awg-1", "awg-2", "finalize", "finalize-hysteria"))
    parser.add_argument("--source", default="/opt/devour-src")
    parser.add_argument("--root", default="/opt/devour-l2/engines")
    parser.add_argument("--snapshot-manifest", default="/opt/devour-l2/source-initial.sha256")
    parser.add_argument("--reuse-hysteria-inputs", default="/opt/devour-l2/engines")
    parser.add_argument("--module-cache", type=Path, help="prefetched Go module cache for prepare-release")
    parser.add_argument("--security-archives", type=Path, help="verified module archives for prepare-release")
    parser.add_argument("--hysteria-arch", choices=("amd64", "arm64"), default="amd64",
                        help="target for prepare-hysteria, retained by later build stages")
    parser.add_argument("--jobs", type=int, choices=range(1, 7), default=6)
    args = parser.parse_args()
    source, root = Path(args.source).resolve(), Path(args.root).resolve()
    if sys.platform != "linux" or not source.is_dir() or not str(root).startswith("/opt/devour-l2/"):
        raise RuntimeError("Requires Linux, existing snapshot source, and an owned /opt/devour-l2 subdirectory")
    if Path("/var/tmp/devour-pause").exists():
        raise RuntimeError("Pause flag exists; stage not started (flag preserved)")
    root.mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(exist_ok=True)
    with (root / ".stage.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pins = pins_from(source / "cmake/ProtocolEnginePins.cmake")
        if args.stage == "prepare":
            prepare(source, root, pins, args.snapshot_manifest)
        elif args.stage == "prepare-release":
            if args.module_cache is None or args.security_archives is None:
                parser.error("prepare-release requires --module-cache and --security-archives")
            prepare(source, root, pins, args.snapshot_manifest, args.module_cache.resolve(),
                    args.security_archives.resolve())
        elif args.stage == "prepare-hysteria":
            reuse = Path(args.reuse_hysteria_inputs).resolve()
            if reuse == root:
                raise RuntimeError("Use a fresh engine root for the managed Hysteria build")
            prepare_hysteria_only(source, root, pins, args.snapshot_manifest, reuse, args.hysteria_arch)
        elif args.stage in ("finalize", "finalize-hysteria"):
            finalize(source, root, pins, hysteria_only=args.stage == "finalize-hysteria")
        else:
            build(source, root, pins, args.stage, args.jobs)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("ERROR: " + str(error), file=sys.stderr, flush=True)
        sys.exit(1)
