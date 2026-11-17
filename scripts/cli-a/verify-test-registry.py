"""Verify exact phase manifest bindings against read-only CTest JSON.

This validates registration, never treats disabled tests as executed, and does
not execute any command found in either input. Source safety review remains a
separate admission step before the first CTest invocation.
"""
import argparse
import collections
import json
import pathlib
import re
import subprocess
import sys


def normalized(value):
    if "/" not in value and "\\" not in value:
        return value
    path = value.replace("\\", "/")
    return path.casefold() if sys.platform == "win32" else path


def verify(manifest, registry, source, build, python):
    if manifest.get("schema") != "devour.cli-a.phase.v1":
        raise ValueError("unknown phase manifest schema")
    phase = manifest["phase"]
    label = manifest["label"]
    if label != "cli-" + phase or manifest["aggregateTarget"] != "devour_cli_" + phase + "_tests":
        raise ValueError("phase/label/aggregate binding mismatch")
    tests = registry.get("tests", [])
    counts = collections.Counter(test["name"] for test in tests)
    duplicates = [name for name, count in counts.items() if count != 1]
    if duplicates:
        raise ValueError("duplicate CTest names: " + repr(duplicates))
    selected = {}
    for test in tests:
        properties = {item["name"]: item["value"] for item in test.get("properties", [])}
        if label in properties.get("LABELS", []):
            selected[test["name"]] = (test, properties)
    declared = {item["name"]: item for item in manifest["tests"]}
    if phase == "a3":
        exact = {"cli-a3.owner-before-composition", "cli-a3.owner-aliases", "cli-a3.owner-race",
                 "cli-a3.owner-revocation", "cli-a3.owner-mutation-control", "cli-a3.registry"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A3 names changed")
    if phase == "a4":
        exact = {"cli-a4.desired-state", "cli-a4.operation-ledger", "cli-a4.transaction-crash-points",
                 "cli-a4.idempotency-cas", "cli-a4.stop-revokes-intent", "cli-a4.receipt-adoption",
                 "cli-a4.ownership-mutation-control"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A4 names changed")
    if phase == "a5":
        exact = {"cli-a5.protocol", "cli-a5.snapshot-redaction", "cli-a5.command-catalog",
                 "cli-a5.pipe-auth-contract", "cli-a5.operation-dispatch", "cli-a5.event-resnapshot",
                 "cli-a5.slow-consumer", "cli-a5.mutual-trust"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A5 names changed")
    if phase == "a6":
        exact = {"cli-a6.daemon-host", "cli-a6.launcher-election", "cli-a6.supervisor-policy",
                 "cli-a6.detach-lifetime", "cli-a6.crash-continuation", "cli-a6.upgrade-drain",
                 "cli-a6.stop-during-drain", "cli-a6.no-gui-launch"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A6 names changed")
    if phase == "a7":
        exact = {"cli-a7.storage-single-writer", "cli-a7.dpapi-identity-contract",
                 "cli-a7.dpapi-restart-roundtrip", "cli-a7.gui-property-parity",
                 "cli-a7.gui-remote-actions", "cli-a7.language-revision",
                 "cli-a7.frontend-no-store-writes"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A7 names changed")
        lab = declared["cli-a7.dpapi-restart-roundtrip"]
        if lab["safety"] != "native-helper" or not lab.get("disabled"):
            raise ValueError("A7 DPAPI restart must remain disabled native-helper/lab-only")
        for name, item in declared.items():
            if not item.get("symbols") or not item.get("evidence"):
                raise ValueError("A7 requires source/symbol/evidence binding: " + name)
            if name != "cli-a7.dpapi-restart-roundtrip" and item["safety"] not in {"pure", "inert"}:
                raise ValueError("A7 host-PC gate must be pure/inert: " + name)
    if phase == "a8":
        exact = {"cli-a8.agent-caller-roles", "cli-a8.trust-atomic-update", "cli-a8.frontend-cannot-call-agent",
                 "cli-a8.trust-upgrade-restore", "cli-a8.trust-rollback", "cli-a8.old-new-client-binding",
                 "cli-a8.owner-stop-authority"}
        lab = {"cli-a8.trust-upgrade-restore", "cli-a8.trust-rollback", "cli-a8.old-new-client-binding"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A8 names changed")
        for name, item in declared.items():
            if not item.get("symbols") or not item.get("evidence"):
                raise ValueError("A8 requires source/symbol/evidence binding: " + name)
            if name in lab:
                if item["safety"] != "installer" or not item.get("disabled"):
                    raise ValueError("A8 installed upgrade gate must remain disabled lab-only: " + name)
            elif item["safety"] not in {"pure", "inert"} or item.get("disabled"):
                raise ValueError("A8 off-lab gate requires enabled pure/inert binding: " + name)
    if phase == "a9":
        exact = {"cli-a9.parser", "cli-a9.json", "cli-a9.secret-input",
                 "cli-a9.real-daemon-bridge", "cli-a9.detach-lifecycle",
                 "cli-a9.readonly-no-launch", "cli-a9.legacy-hold-fence", "cli-a9.emergency-stop"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A9 names changed")
        for name, item in declared.items():
            if item["safety"] not in {"pure", "inert"} or item.get("disabled"):
                raise ValueError("A9 host-PC proof must be enabled pure/inert: " + name)
            if not item.get("symbols") or not item.get("evidence"):
                raise ValueError("A9 requires source/symbol/evidence binding: " + name)
            if not item.get("a12NotExecuted"):
                raise ValueError("A9 requires explicit A12 native proof boundary: " + name)
    if phase == "a10":
        exact = {"cli-a10.account-key-workflows", "cli-a10.route-protocol-workflows",
                 "cli-a10.protection-workflows", "cli-a10.split-workflows",
                 "cli-a10.local-network-workflows", "cli-a10.presentation-workflows",
                 "cli-a10.confirmation-policy", "cli-a10.intent-matched-completion"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A10 names changed")
        for name, item in declared.items():
            if item["safety"] not in {"pure", "inert"} or item.get("disabled"):
                raise ValueError("A10 host-PC proof must be enabled pure/inert: " + name)
            if not item.get("symbols") or not item.get("evidence") or not item.get("a12NotExecuted"):
                raise ValueError("A10 requires source/symbol/evidence and A12 boundary: " + name)
    if phase == "a16":
        exact = {"cli-a16.linux-headless-graph", "cli-a16.linux-platform-composition",
                 "cli-a16.namespace-boundary", "cli-a16.pty-contract", "cli-a16.linux-registry"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A16 names changed")
        for name, item in declared.items():
            if not item.get("symbols") or not item.get("evidence") or not item.get("prerequisite"):
                raise ValueError("A16 requires source/symbol/evidence/prerequisite binding: " + name)
            if name == "cli-a16.namespace-boundary":
                if item["safety"] != "network-lab" or not item.get("disabled"):
                    raise ValueError("A16 namespace gate must remain disabled without explicit lab configure")
            elif item["safety"] not in {"pure", "inert"} or item.get("disabled"):
                raise ValueError("A16 non-network gate requires enabled pure/inert binding: " + name)
    if phase == "a11":
        exact = {"cli-a11.layout", "cli-a11.commands", "cli-a11.terminal-contract",
                 "cli-a11.runtime-bridge", "cli-a11.translations", "cli-a11.workflows",
                 "cli-a11.confirmations", "cli-a11.ftxui-build-receipt", "cli-a11.no-demo-production"}
        if set(declared) != exact:
            raise ValueError("PLAN-A exact A11 names changed")
        for name, item in declared.items():
            if item["safety"] not in {"pure", "inert"} or item.get("disabled"):
                raise ValueError("A11 host-PC proof must be enabled pure/inert: " + name)
            if not item.get("symbols") or not item.get("evidence") or not item.get("a12NotExecuted"):
                raise ValueError("A11 requires source/symbol/evidence and A12 boundary: " + name)
    if len(declared) != len(manifest["tests"]):
        raise ValueError("duplicate phase manifest names")
    if not selected:
        raise ValueError("zero tests selected by phase label")
    if set(selected) != set(declared):
        raise ValueError("exact label set mismatch missing=%r unexpected=%r" %
                         (sorted(set(declared) - set(selected)), sorted(set(selected) - set(declared))))
    replacements = {"${SOURCE_DIR}": str(source.resolve()), "${BUILD_DIR}": str(build.resolve())}
    if python:
        replacements["${PYTHON3}"] = str(python.resolve())
    for name, expected in declared.items():
        test, properties = selected[name]
        if expected["safety"] not in {"pure", "inert", "native-helper", "os-session", "installer", "network-lab", "owner-live"}:
            raise ValueError("unknown safety class: " + name)
        if phase in {"a3", "a4", "a5", "a6"} and (expected["safety"] not in {"pure", "inert"} or
                               not expected.get("symbols") or not expected.get("evidence")):
            raise ValueError(phase.upper() + " requires inert host-PC symbols/evidence binding: " + name)
        disabled = properties.get("DISABLED", False)
        expected_disabled = expected.get("disabled", expected["safety"] not in {"pure", "inert"})
        if phase == "a16" and name == "cli-a16.namespace-boundary":
            cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
            enabled = re.findall(r"^DEVOUR_CLI_A16_LAB:BOOL=(ON|OFF)$", cache, re.M)
            if len(enabled) != 1:
                raise ValueError("A16 lab admission cache flag missing or ambiguous")
            expected_disabled = enabled[0] != "ON"
        if disabled != expected_disabled:
            raise ValueError("disabled state mismatch: " + name)
        if properties.get("LABELS") != [label]:
            raise ValueError("exact phase labels changed: " + name)
        if properties.get("WILL_FAIL", False):
            raise ValueError("WILL_FAIL must never turn a product failure green: " + name)
        command = []
        for argument in expected["command"]:
            for token, replacement in replacements.items():
                argument = argument.replace(token, replacement)
            if "${" in argument:
                raise ValueError("unresolved command binding %r for %s" % (argument, name))
            command.append(argument)
        actual = test.get("command", [])
        if [normalized(item) for item in actual] != [normalized(item) for item in command]:
            raise ValueError("exact command changed for %s expected=%r actual=%r" % (name, command, actual))
        if expected["safety"] in {"pure", "inert"}:
            joined = " ".join(actual).replace("\\", "/")
            if re.search(r"(?:desktop-windows-release|TrialStation|vcpkg_installed/vcpkg/blds|--(?:install|connect)|AllowedClientSha256)", joined, re.I):
                raise ValueError("production/lab fixture leakage in phase command: " + name)
        source_file = source / expected["source"]
        if not source_file.is_file():
            raise ValueError("bound source is absent: " + str(source_file))
    return sorted(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=pathlib.Path)
    parser.add_argument("--ctest-json", "--registry", dest="registry", type=pathlib.Path,
                        help="Saved raw CTest JSON; otherwise obtain read-only --show-only=json-v1 from --build")
    parser.add_argument("--build", required=True, type=pathlib.Path)
    parser.add_argument("--source", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument("--python", type=pathlib.Path)
    args = parser.parse_args()
    try:
        if args.registry:
            registry = json.loads(args.registry.read_text(encoding="utf-8-sig"))
        else:
            discovery = subprocess.run(["ctest", "--test-dir", str(args.build), "--show-only=json-v1"],
                                       text=True, encoding="utf-8-sig", capture_output=True, check=False)
            if discovery.returncode:
                raise ValueError("read-only CTest registry discovery failed: " + discovery.stderr)
            registry = json.loads(discovery.stdout)
        names = verify(json.loads(args.manifest.read_text(encoding="utf-8-sig")), registry,
                       args.source, args.build, args.python or pathlib.Path(sys.executable))
        print("GREEN: exact phase registry bindings verified (%d tests): %s" % (len(names), ", ".join(names)))
        return 0
    except (ValueError, KeyError, OSError, TypeError) as error:
        print("RED: registry: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
