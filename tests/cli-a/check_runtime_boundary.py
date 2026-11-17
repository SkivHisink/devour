"""Check the generated Windows link graph, without executing a product binary."""
import argparse
import pathlib
import re
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=pathlib.Path, required=True)
    parser.add_argument("--consumer", default="devour_client_runtime_headless_tests.exe")
    parser.add_argument("--runtime-library", default="devour_client_runtime.lib")
    parser.add_argument("--expect-gui-rejection", action="store_true")
    parser.add_argument("--require-whole-archive", action="store_true")
    args = parser.parse_args()
    graph = (args.build / "build.ninja").read_text(encoding="utf-8")
    if not re.search(r"^build " + re.escape(args.runtime_library) + r": CXX_STATIC_LIBRARY_LINKER", graph, re.M):
        sys.exit("RED: no independently linkable shared client runtime on this tree")
    match = re.search(r"^build " + re.escape(args.consumer) + r": CXX_EXECUTABLE_LINKER[^\n]*\n(?:(?:  [^\n]*|)\n)*", graph, re.M)
    if not match:
        sys.exit("RED: headless consumer is absent from the generated executable graph")
    libraries = re.search(r"^  LINK_LIBRARIES = (.*)$", match.group(), re.M)
    if not libraries:
        sys.exit("RED: consumer link libraries cannot be inspected")
    libraries = libraries.group(1)
    if args.require_whole_archive:
        payloads = re.findall(r'(?:/|-)WHOLEARCHIVE:(?:"([^"]+)"|([^\s"]+))', match.group(), re.I)
        whole_archives = {pathlib.PureWindowsPath(quoted or plain).name.lower()
                          for quoted, plain in payloads}
        if args.runtime_library.lower() not in whole_archives:
            sys.exit("RED: headless executable must resolve every production runtime archive member")
    for required in (args.runtime_library, "Qt6Core.lib", "Qt6Network.lib"):
        if required.lower() not in libraries.lower():
            sys.exit("RED: missing required runtime dependency: " + required)
    forbidden = re.findall(r"\bQt6(?:Gui|Qml\w*|Quick\w*|Widgets)\w*[.]lib\b", libraries, re.I)
    if forbidden:
        if args.expect_gui_rejection:
            print("GREEN: negative control rejected actual GUI link closure: " + ", ".join(sorted(set(forbidden))))
            return
        sys.exit("RED: GUI dependencies in consumer link closure: " + ", ".join(sorted(set(forbidden))))
    if args.expect_gui_rejection:
        sys.exit("RED: negative control no longer contains the expected GUI dependency")
    qt_libraries = {name.lower() for name in re.findall(r"\bQt6\w+[.]lib\b", libraries, re.I)}
    allowed_qt = {"qt6core.lib", "qt6network.lib", "qt6bundledzlib.lib", "qt6bundledpcre2.lib"}
    unexpected_qt = qt_libraries - allowed_qt
    if unexpected_qt:
        sys.exit("RED: unexpected Qt module in Core/Network consumer: " + ", ".join(sorted(unexpected_qt)))
    print("GREEN: actual executable link closure contains runtime and only Core/Network Qt modules plus bundled support")


if __name__ == "__main__":
    main()
