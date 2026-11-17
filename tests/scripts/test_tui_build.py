"""Read-only product TUI dependency, source, CRT, PE and generated-graph gate.

No executable, compiler, native helper, package manager or terminal is started.
The optional receipt records measured files; mere metadata is never acceptance.
"""
import argparse
import copy
from collections import Counter
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import sys
import tarfile


COMMIT = "f921fad208912747c17d129a8ef75ec7624b6eec"
SHA512 = ("f04222b545ce1a4f35e3285c8ec146e4d2bfed7f7e2860adc272014e46b2389f09b3d"
          "257c152c4a966de84c3a00be1c5d69abd1d1b2da20e7dce9b60016cd85b")
REQUIRED = {"devour_product_tui.lib", "ftxui-component.lib", "ftxui-dom.lib", "ftxui-screen.lib"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path, algorithm="sha256"):
    return hashlib.new(algorithm, path.read_bytes()).hexdigest()


def basename(value):
    return pathlib.PureWindowsPath(value.replace("$:", ":")).name.lower()


def ninja_nodes(graph):
    nodes = {}
    # Preserve Windows escaping until after recognizing the rule separator.
    graph = graph.replace("$\n", "")
    for match in re.finditer(r"^build (.+?): ([^\n]*)(?:\n((?:  [^\n]*\n|\n)*))?", graph, re.M):
        outputs, first, variables = match.groups()
        rule, _, inputs = first.partition(" ")
        values = dict(re.findall(r"^  ([A-Za-z_]+) = (.*)$", variables or "", re.M))
        node = {"rule": rule, "inputs": inputs, "variables": values}
        for output in outputs.split(" "):
            if output not in ("|", "||"):
                nodes[output] = node
    return nodes


def link_block(nodes, binary):
    matches = [(key, node) for key, node in nodes.items()
               if basename(key) == binary.lower() and "CXX_EXECUTABLE_LINKER" in node["rule"]]
    require(len(matches) == 1, "actual executable link node missing or ambiguous: " + binary)
    return matches[0]


def check_product_graph(nodes, binary="devour.exe"):
    key, root = link_block(nodes, binary)
    libraries = root["variables"].get("LINK_LIBRARIES", "")
    linked_names = {basename(path.strip('"')) for path in re.findall(r'"[^\"]+"|\S+', libraries)}
    require(REQUIRED <= linked_names,
            "product executable misses pinned TUI link dependencies: " + ", ".join(sorted(REQUIRED - linked_names)))
    require(re.search(r"(?:/|-)subsystem:console", root["variables"].get("LINK_FLAGS", ""), re.I),
            "product link must retain Windows console subsystem")
    visited = set()
    pending = [key]
    closure = []
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        node = nodes.get(current)
        if not node:
            continue
        payload = current + " " + node["inputs"] + " " + node["variables"].get("LINK_LIBRARIES", "")
        closure.append(payload)
        require(not re.search(r"(?:Qt6(?:Gui|Qml\w*|Quick\w*|Widgets)\w*\.lib|"
                              r"FakeControlServer|devour_fake_agent|tui[/\\]main[.]cpp|devour-tui-demo)", payload, re.I),
                "forbidden GUI/fake/demo dependency in transitive product closure: " + current)
        pending.extend(part for part in node["inputs"].split(" ") if part not in ("|", "||"))
    joined = "\n".join(closure)
    require("TuiApplication.cpp" in joined, "TUI presentation has no compiled source in the product closure")
    return root, visited


def assert_rejected(nodes, label):
    try:
        check_product_graph(nodes)
    except ValueError as error:
        return {"control": label, "rejected": True, "reason": str(error)}
    raise ValueError("negative graph control incorrectly accepted: " + label)


def negative_graph_controls(nodes):
    controls = []
    root_key, _ = link_block(nodes, "devour.exe")
    missing = copy.deepcopy(nodes)
    missing[root_key]["variables"]["LINK_LIBRARIES"] = re.sub(
        r"ftxui-dom[.]lib", "removed-dom.lib", missing[root_key]["variables"]["LINK_LIBRARIES"], flags=re.I)
    controls.append(assert_rejected(missing, "actual product link with the dom library removed"))
    tui_keys = [key for key, value in nodes.items()
                if basename(key) == "devour_product_tui.lib" and "STATIC_LIBRARY_LINKER" in value["rule"]]
    require(len(tui_keys) == 1, "cannot locate actual TUI archive for transitive graph mutation")
    # Mutate a copy of the measured product graph below the archive edge, never
    # a hand-authored passing graph. The gate must inspect transitive inputs.
    for forbidden in ("FakeControlServer.cpp", "Qt6Gui.lib"):
        changed = copy.deepcopy(nodes)
        changed[tui_keys[0]]["inputs"] += " " + forbidden
        controls.append(assert_rejected(changed, "actual TUI archive with transitive " + forbidden))
    return controls


def archive_receipt(source, build):
    package = source / "third_party" / "ftxui" / ("ArthurSonzogni-FTXUI-" + COMMIT + ".tar.gz")
    require(package.is_file(), "pinned source package is absent")
    require(digest(package, "sha512") == SHA512, "source package is not the reviewed SHA512 pin")
    root = build / "_deps" / "ftxui-src"
    measured = []
    links = []
    with tarfile.open(package, "r:gz") as archive:
        package_root = "FTXUI-" + COMMIT

        def normalized_path(value, parent=()):
            # Resolve only archive metadata, never the live filesystem. Windows
            # drive/UNC paths, escaped roots and ambiguous separators are denied.
            require(value and "\\" not in value and ":" not in value and "\0" not in value and
                    not value.startswith("/"), "unsafe source package path or link target")
            parts = list(parent)
            for part in value.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    require(len(parts) > 1, "source package link escapes its pinned root")
                    parts.pop()
                else:
                    parts.append(part)
            require(parts and parts[0] == package_root, "source package path is outside the pinned root")
            return pathlib.PurePosixPath(*parts)

        members = {}
        case_names = set()
        for member in archive.getmembers():
            require(".." not in pathlib.PurePosixPath(member.name).parts, "unsafe source package member")
            relative = normalized_path(member.name)
            require(str(relative).casefold() not in case_names, "duplicate or case-aliased source package member")
            require(member.isdir() or member.isfile() or member.issym() or member.islnk(),
                    "source package contains an unsupported special member")
            case_names.add(str(relative).casefold())
            members[str(relative)] = member

        def resolve_member(relative):
            visited = set()
            while True:
                require(str(relative) not in visited, "source package contains a link cycle")
                visited.add(str(relative))
                require(str(relative) in members, "source package link target is missing")
                member = members[str(relative)]
                if member.issym() or member.islnk():
                    parent = relative.parent.parts if member.issym() else ()
                    relative = normalized_path(member.linkname, parent)
                    continue
                require(member.isfile(), "source package links must resolve to a regular package file")
                return relative, member

        def checked_path(relative, allow_final_link=False):
            actual = root
            for index, part in enumerate((None,) + relative.parts):
                if part is not None:
                    actual = actual / part
                info = actual.lstat()
                final = index == len(relative.parts)
                reparse = bool(getattr(info, "st_file_attributes", 0) &
                               getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
                if final and allow_final_link and stat.S_ISLNK(info.st_mode):
                    continue
                require(not stat.S_ISLNK(info.st_mode) and not reparse,
                        "unreviewed filesystem link/reparse point in compiled source cache: " + str(actual))
                require(stat.S_ISREG(info.st_mode) if final else stat.S_ISDIR(info.st_mode),
                        "unexpected compiled source cache file type: " + str(actual))
            return actual

        for name, member in members.items():
            relative = pathlib.PurePosixPath(name)
            if member.isfile():
                actual = checked_path(relative)
                expected = archive.extractfile(member).read()
                require(actual.read_bytes() == expected,
                        "compiled source cache differs from reviewed package: " + name)
                measured.append((name, hashlib.sha256(expected).hexdigest()))
            elif member.issym() or member.islnk():
                resolved, resolved_member = resolve_member(relative)
                expected = archive.extractfile(resolved_member).read()
                actual = checked_path(relative, allow_final_link=member.issym())
                actual_target = None
                if actual.is_symlink():
                    target = os.readlink(actual).replace("\\", "/")
                    actual_target = normalized_path(target, relative.parent.parts)
                    declared_target = normalized_path(member.linkname, relative.parent.parts)
                    require(actual_target == declared_target, "extracted source link target differs from package metadata")
                    # Inspect the verified terminal regular file directly; do
                    # not open/follow a live symlink merely to compare bytes.
                    require(checked_path(resolved).read_bytes() == expected,
                            "extracted source link resolves to different package bytes")
                    representation = "symbolic_link"
                else:
                    require(actual.read_bytes() == expected, "materialized source link differs from package target bytes")
                    representation = "materialized_regular_file"
                links.append({"path": name, "kind": "symlink" if member.issym() else "hardlink",
                              "target": member.linkname, "resolved_package_file": str(resolved),
                              "extracted_representation": representation,
                              "actual_target": str(actual_target) if actual_target is not None else None,
                              "sha256": hashlib.sha256(expected).hexdigest()})
    require(len(measured) > 200, "pinned package source inventory is incomplete")
    license_path = root / ("FTXUI-" + COMMIT) / "LICENSE"
    license_data = license_path.read_bytes()
    require(b"The MIT License" in license_data and b"Arthur Sonzogni" in license_data,
            "upstream MIT attribution missing")
    for path in (source / "third_party" / "ftxui" / "LICENSE", build / "licenses" / "FTXUI-LICENSE.txt"):
        require(path.is_file() and path.read_bytes() == license_data, "license receipt differs from package: " + str(path))
    return {"version": "7.0.3", "commit": COMMIT, "archive_sha512": SHA512,
            "source_files": len(measured), "source_tree_sha256": hashlib.sha256(
                json.dumps({"files": sorted(measured), "links": sorted(links, key=lambda item: item["path"])},
                           sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "source_links": sorted(links, key=lambda item: item["path"]),
            "license_sha256": hashlib.sha256(license_data).hexdigest(),
            "method": "fresh offline pinned source-package add_subdirectory; overlay not executed"}


def coff_directives(data):
    require(len(data) >= 20, "compiled COFF object is truncated")
    require(struct.unpack_from("<H", data)[0] == 0x8664, "expected built x64 COFF object")
    sections = struct.unpack_from("<H", data, 2)[0]
    optional_size = struct.unpack_from("<H", data, 16)[0]
    for offset in range(20 + optional_size, 20 + optional_size + sections * 40, 40):
        require(offset + 40 <= len(data), "compiled object section table is truncated")
        if data[offset:offset + 8].rstrip(b"\0") == b".drectve":
            size, start = struct.unpack_from("<II", data, offset + 16)
            require(start + size <= len(data), "compiled object directives are truncated")
            return data[start:start + size].decode("ascii", errors="replace")
    raise ValueError("built object lacks inspectable CRT directives")


def archive_object_hashes(data):
    require(data.startswith(b"!<arch>\n"), "built library is not a COFF archive")
    hashes = []
    offset = 8
    while offset < len(data):
        require(offset + 60 <= len(data), "truncated built archive member header")
        header = data[offset:offset + 60]
        require(header[58:60] == b"`\n", "invalid built archive member header")
        name = header[:16].decode("ascii").strip()
        size = int(header[48:58].decode("ascii").strip())
        start = offset + 60
        require(start + size <= len(data), "truncated built archive member body")
        if name not in ("/", "//", "/SYM64/"):
            hashes.append(hashlib.sha256(data[start:start + size]).hexdigest())
        offset = start + size + size % 2
    return Counter(hashes)


def static_crt_receipts(build, nodes):
    receipts = []
    for library in sorted(REQUIRED):
        matches = [(key, node) for key, node in nodes.items()
                   if basename(key) == library and "STATIC_LIBRARY_LINKER" in node["rule"]]
        require(len(matches) == 1, "missing actual static archive node: " + library)
        output, archive = matches[0]
        archive_path = build / output.replace("\\", "/").replace("$:", ":")
        require(archive_path.is_file() and archive_path.read_bytes().startswith(b"!<arch>\n"),
                "actual static library is absent or not a COFF archive: " + library)
        objects = [part for part in archive["inputs"].split(" ") if part.lower().endswith(".obj")]
        require(objects, "static library has no compiled object inputs: " + library)
        object_receipts = []
        for obj in objects:
            node = nodes.get(obj)
            require(node and "CXX_COMPILER" in node["rule"], "archive object has no actual compile command: " + obj)
            flags = node["variables"].get("FLAGS", "")
            # CMake's MSVC rule may spell accepted cl.exe switches with either
            # prefix. COFF directives below independently verify the actual CRT.
            require(re.search(r"(?:^|\s)[/-]MT(?:d)?(?:\s|$)", flags) and
                    not re.search(r"(?:^|\s)[/-]MD(?:d)?(?:\s|$)", flags), "object was not compiled with static CRT: " + obj)
            path = build / obj.replace("\\", "/").replace("$:", ":")
            require(path.is_file(), "compiled object missing: " + obj)
            directives = coff_directives(path.read_bytes()).upper().replace('"', "")
            require(re.search(r"DEFAULTLIB:LIBCMTD?\b", directives) and
                    not re.search(r"(?:DEFAULTLIB:MSVCRTD?\b|RUNTIMELIBRARY=MD_)", directives),
                    "compiled object CRT directives disagree with static build flags: " + obj)
            object_receipts.append({"path": obj, "sha256": digest(path)})
        require(Counter(item["sha256"] for item in object_receipts) == archive_object_hashes(archive_path.read_bytes()),
                "built archive members do not exactly match its actual compiled object inputs: " + library)
        receipts.append({"path": output, "sha256": digest(archive_path), "bytes": archive_path.stat().st_size,
                         "static_crt_objects": len(objects), "objects": object_receipts})
    return receipts


def pe_receipt(binary):
    data = binary.read_bytes()
    require(data[:2] == b"MZ", "product binary is not a Windows PE")
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    require(data[pe:pe + 4] == b"PE\0\0", "invalid PE signature")
    machine, sections = struct.unpack_from("<HH", data, pe + 4)
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    require(machine == 0x8664 and struct.unpack_from("<H", data, optional)[0] == 0x20b, "product binary must be x64 PE32+")
    require(struct.unpack_from("<H", data, optional + 68)[0] == 3, "product binary must be Windows CUI")
    section_table = optional + optional_size

    def file_offset(rva):
        for index in range(sections):
            offset = section_table + index * 40
            virtual_size, virtual_address, raw_size, raw_address = struct.unpack_from("<IIII", data, offset + 8)
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                return raw_address + rva - virtual_address
        raise ValueError("unmapped product PE import RVA")

    import_rva, import_size = struct.unpack_from("<II", data, optional + 112 + 8)
    imports = []
    if import_rva and import_size:
        offset = file_offset(import_rva)
        while any(data[offset:offset + 20]):
            name_rva = struct.unpack_from("<I", data, offset + 12)[0]
            name_offset = file_offset(name_rva)
            end = data.find(b"\0", name_offset)
            require(end != -1, "unterminated product DLL import")
            imports.append(data[name_offset:end].decode("ascii"))
            offset += 20
            require(offset + 20 <= len(data), "truncated product import table")
    forbidden = [name for name in imports if re.search(r"^(?:Qt6|ftxui|msvcp|vcruntime|ucrtbase|msvcrt)", name, re.I)]
    require(not forbidden, "dynamic Qt/FTXUI/CRT in product PE imports: " + ", ".join(forbidden))
    return {"path": str(binary), "sha256": digest(binary), "bytes": len(data), "machine": "x64",
            "subsystem": "Windows CUI", "imports": sorted(imports)}


def scanner_receipt(source, build, graph):
    rules_path = build / "CMakeFiles" / "rules.ninja"
    scanner_commands = [line.strip() for line in (graph + "\n" + rules_path.read_text(encoding="utf-8")).splitlines()
                        if "qmlimportscanner" in line.lower() and "command =" in line.lower()]
    root = str(source.resolve()).replace("\\", "/").lower().rstrip("/")
    for command in scanner_commands:
        normalized = command.replace("\\", "/").replace("$:", ":").lower()
        require("out/diag" not in normalized, "qmlimportscanner command reads out/diag/**")
        for match in re.finditer(r'-rootpath\s+(?:"([^"]+)"|(\S+))', normalized):
            scan_root = (match.group(1) or match.group(2)).rstrip("/")
            require(scan_root != root and not root.startswith(scan_root + "/"),
                    "directory-wide qmlimportscanner would cross the forbidden out/diag boundary")
    return {"scanner_commands": len(scanner_commands), "out_diag_reads": 0,
            "proof": "all generated Ninja/rules scanner command roots inspected; no scanner subprocess launched"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=pathlib.Path)
    parser.add_argument("--build", required=True, type=pathlib.Path)
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--receipt", type=pathlib.Path)
    args = parser.parse_args()
    try:
        graph_path = args.build / "build.ninja"
        graph = graph_path.read_text(encoding="utf-8")
        nodes = ninja_nodes(graph)
        check_product_graph(nodes, args.binary.name)
        libraries = static_crt_receipts(args.build, nodes)
        require(all(args.binary.stat().st_mtime_ns >= (args.build / item["path"].replace("\\", "/")).stat().st_mtime_ns
                    for item in libraries), "product executable predates an actual linked TUI/FTXUI archive")
        receipt = {"status": "PASS", "graph_sha256": digest(graph_path),
                   "negative_graph_controls": negative_graph_controls(nodes),
                   "source": archive_receipt(args.source, args.build),
                   "libraries": libraries,
                   "binary": pe_receipt(args.binary),
                   "qml_scanner": scanner_receipt(args.source, args.build, graph)}
        if args.receipt:
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("GREEN: actual product closure, pinned complete source, four static archives/CRT, PE imports and MIT license")
        print("GREEN: missing-dom and transitive GUI/fake graph mutations rejected; no scanner reads out/diag/**")
        print(json.dumps({"binary_sha256": receipt["binary"]["sha256"],
                          "archive_sha512": receipt["source"]["archive_sha512"],
                          "static_crt_objects": sum(item["static_crt_objects"] for item in receipt["libraries"]),
                          "source_files": receipt["source"]["source_files"]}, sort_keys=True))
    except (ValueError, OSError, struct.error, tarfile.TarError) as error:
        print("RED: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
