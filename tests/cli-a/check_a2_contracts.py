"""Read-only A2 graph and code-motion contracts; never execute a product binary.

The frozen method digests below are taken from the .42/A1 pre-edit source.
They normalize only whitespace/comments and the moved class qualifier. A
different assertion, timeout, fence or call order therefore fails the check.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import sys


TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|R"(?P<tag>\w*)\([\s\S]*?\)(?P=tag)"|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_]\w*|\d+(?:\.\d+)?|::|&&|\|\||->|[^\s]')


def tokens(source):
    return [m.group() for m in TOKEN.finditer(source)
            if not m.group().startswith(("//", "/*"))]


def method_body(source, owner, name):
    signature = re.search(r"(?m)^[^\n;{}]*\b" + owner + r"::" + name + r"\s*\(", source)
    if not signature:
        raise AssertionError("missing method definition: " + owner + "::" + name)
    stream = tokens(source[signature.start():])
    opening = stream.index("{")
    depth = 0
    for end in range(opening, len(stream)):
        depth += stream[end] == "{"
        depth -= stream[end] == "}"
        if depth == 0:
            body = stream[opening:end + 1]
            normalized = ["RuntimeController" if t in {"ApplicationController", "ClientOrchestrator"} else t for t in body]
            return hashlib.sha256(" ".join(normalized).encode()).hexdigest()
    raise AssertionError("unclosed method body: " + name)


def check_motion(source_root, names):
    runtime = (source_root / "src/client_runtime/ClientOrchestrator.cpp").read_text(encoding="utf-8-sig")
    gui = (source_root / "app/ApplicationController.cpp").read_text(encoding="utf-8-sig")
    for name in names:
        expected = FROZEN_METHODS[name]
        owner, source = ("ApplicationController", gui) if name in PRESENTATION_METHODS else ("ClientOrchestrator", runtime)
        actual = method_body(source, owner, name)
        if actual != expected:
            raise AssertionError("pre-edit .42 method body changed: " + owner + "::" + name + " expected=" + expected + " actual=" + actual)
    print("GREEN: %d frozen .42 method bodies retain tokens and call order" % len(names))


def source_owners(graph):
    owners = collections.defaultdict(list)
    for line in graph.splitlines():
        match = re.match(r"build (.+?): CXX_COMPILER[^ ]* (.+?)(?: \|.*)?$", line)
        if match:
            source = match[2].replace("$:", ":").replace("$ ", " ").replace("\\", "/")
            owners[source].append(match[1])
    return owners


def single_runtime_owner(source_root, build):
    graph = (build / "build.ninja").read_text(encoding="utf-8-sig")
    owners = source_owners(graph)
    fixture_compilations = []
    for leaf in RUNTIME_SOURCES:
        matches = [outputs for source, outputs in owners.items() if source.endswith("/" + leaf)]
        flattened = [output for outputs in matches for output in outputs]
        runtime = [output for output in flattened if "CMakeFiles/devour_client_runtime.dir/" in output.replace("\\", "/")]
        others = [output for output in flattened if output not in runtime]
        fixtures = [output for output in others if re.search(r"CMakeFiles/devour_[^/]*_tests[.]dir/", output.replace("\\", "/"))]
        invalid = [output for output in others if output not in fixtures]
        if len(runtime) != 1 or invalid:
            raise AssertionError("runtime source must have one production owner and no application copy: " + leaf + " -> " + repr(flattened))
        # An independently compiled fixture is reported, not mistaken for a
        # second production composition. The orchestrator and lifecycle retain
        # strict whole-graph uniqueness because they own mutable runtime state.
        if leaf in {"src/client_runtime/ClientOrchestrator.cpp", "app/ClientLifecycleController.cpp"} and others:
            raise AssertionError("stateful runtime implementation has multiple graph owners: " + leaf + " -> " + repr(flattened))
        fixture_compilations.extend((leaf, output) for output in fixtures)
    moc_owners = []
    for generated in build.glob("*_autogen/mocs_compilation*.cpp"):
        if "moc_ClientOrchestrator.cpp" in generated.read_text(encoding="utf-8-sig"):
            moc_owners.append(generated.parent.name)
    if moc_owners != ["devour_client_runtime_autogen"]:
        raise AssertionError("ClientOrchestrator AUTOMOC must have one runtime owner: " + repr(moc_owners))
    header = (source_root / "app/ApplicationController.h").read_text(encoding="utf-8-sig")
    if not re.search(r"class\s+ApplicationController\s+final\s*:\s*public\s+ClientOrchestrator", header):
        raise AssertionError("desktop adapter must inherit the shared in-process orchestrator")
    if re.search(r"\b(?:core_|configuredAgent_|connectionAuthority_|requestGeneration_)\s*(?:\{|;)", header):
        raise AssertionError("desktop adapter duplicates runtime authority/state")
    print("GREEN: %d production source implementations and AUTOMOC have one runtime owner; GUI inherits that object" % len(RUNTIME_SOURCES))
    for source, output in fixture_compilations:
        print("INFO: independent existing test-fixture compilation: %s -> %s" % (source, output))


def platform_guards(source_root, build):
    source = (source_root / "cmake/ClientRuntimeTargets.cmake").read_text(encoding="utf-8-sig")
    chain = re.search(r"if\(WIN32\)([\s\S]*?)endif\(\)", source)
    if not chain:
        raise AssertionError("runtime composition platform guard chain is absent")
    text = re.sub(r"#[^\n]*", "", chain[0])
    expected = [
        (r"if\(WIN32\)", "app/ClientLifecycleComposition.cpp"),
        (r"elseif\(ANDROID\)", "app/ClientLifecycleCompositionAndroid.cpp"),
        (r"elseif\(APPLE\)", "app/ClientLifecycleCompositionApple.cpp"),
        (r'elseif\(CMAKE_SYSTEM_NAME STREQUAL "Linux"\)', "app/ClientLifecycleCompositionLinux.cpp"),
        (r"else\(\)", "app/ClientLifecycleCompositionUnavailable.cpp"),
    ]
    for index, (guard, filename) in enumerate(expected):
        stop = expected[index + 1][0] if index + 1 < len(expected) else r"endif\(\)"
        branch = re.search(guard + r"([\s\S]*?)" + stop, text)
        if not branch or branch[1].count(filename) != 1:
            raise AssertionError("wrong platform composition branch: " + guard + " -> " + filename)
    for target in ("devour_android_secure_storage", "devour_android_platform_runtime", "devour_android_vpn_service_bridge", "devour_linux_secure_storage", "devour_linux_system_bus_transport"):
        if target not in text:
            raise AssertionError("existing platform dependency lost: " + target)
    if build:
        owners = source_owners((build / "build.ninja").read_text(encoding="utf-8-sig"))
        actual = [path.rsplit("/", 1)[-1] for path, value in owners.items()
                  if "ClientLifecycleComposition" in path and path.endswith(".cpp")
                  and any("devour_client_runtime.dir" in output for output in value)]
        cache = (build / "CMakeCache.txt").read_text(encoding="utf-8-sig")
        if "CMAKE_SYSTEM_NAME:INTERNAL=Windows" in cache or sys.platform == "win32":
            if actual != ["ClientLifecycleComposition.cpp"]:
                raise AssertionError("generated Windows graph has foreign/missing composition: " + repr(actual))
        if re.search(r"^DEVOUR_BUILD_GUI:BOOL=OFF$", cache, re.M):
            # This build directory is intentionally reused. Historical *_DIR
            # entries can survive a new configure without importing a target.
            # Read the current configure's guarded target-discovery receipt,
            # then check actual generated link fragments independently.
            discovery = json.loads((build / "client-runtime-discovery.json").read_text(encoding="utf-8-sig"))
            if discovery.get("noGuiTargets") is not True:
                raise AssertionError("GUI-off configure did not prove absence of imported GUI targets")
            components = discovery.get("configuredComponents")
            if not isinstance(components, list) or not {"Core", "Network"}.issubset(components) or set(components) - {"Core", "Network", "DBus"}:
                raise AssertionError("GUI-off configure discovered unexpected Qt components: " + repr(components))
            headless_blocks = re.findall(r"^build devour_client_orchestrator_headless_tests[.]exe: [^\n]*\n(?:(?:  [^\n]*|)\n)*", (build / "build.ninja").read_text(encoding="utf-8-sig"), re.M)
            if len(headless_blocks) != 1:
                raise AssertionError("GUI-off generated graph has no unique A2 headless consumer")
            for block in headless_blocks:
                if re.search(r"Qt6(?:Gui|Qml\w*|Quick\w*|Widgets)\w*[.]lib", block, re.I):
                    raise AssertionError("GUI-off generated headless graph includes a GUI module")
    print("GREEN: existing Windows/Android/Apple/Linux/unavailable guards and dependencies retained; no Android execution")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument("--build", type=pathlib.Path)
    parser.add_argument("--check", required=True, choices=("single-runtime-owner", "gui-inprocess-parity", "recovery-authority", "platform-guards"))
    args = parser.parse_args()
    try:
        if args.check == "single-runtime-owner":
            if not args.build:
                parser.error("single-runtime-owner requires --build")
            single_runtime_owner(args.source, args.build)
        elif args.check == "platform-guards":
            platform_guards(args.source, args.build)
        else:
            names = list(FROZEN_METHODS) if args.check == "gui-inprocess-parity" else RECOVERY_METHODS
            check_motion(args.source, names)
    except (AssertionError, OSError, ValueError) as error:
        print("RED: " + str(error), file=sys.stderr)
        return 1
    return 0


# BEGIN FROZEN .42/A1 CODE-MOTION CONTRACT
RUNTIME_SOURCES = (
    "src/client_runtime/ClientOrchestrator.cpp",
    "app/ClientAccounts.cpp", "app/ClientLifecycleController.cpp",
    "app/ConfiguredClientLifecycleRuntime.cpp", "app/ClientLifecyclePolicy.cpp",
    "app/SignedClientMetadataRuntime.cpp", "app/ClientDevicesContract.cpp",
    "app/SignedClientDevicesRuntime.cpp", "app/SignedSubscriptionRuntime.cpp",
    "app/CachedSubscriptionOnlyRuntime.cpp", "app/DiagnosticsAgentBridge.cpp",
    "app/DiagnosticsSubmissionRuntime.cpp", "app/DiagnosticsPendingStore.cpp",
    "app/ClientDevicesController.cpp", "app/LocalNetworkController.cpp",
    "app/OwnLocalNetworkController.cpp", "src/client/OwnLocalNetwork.cpp",
    "app/ClientMetadataController.cpp", "app/ClientSubscriptionController.cpp",
    "app/SubscriptionNotificationLedger.cpp", "app/DiagnosticsController.cpp",
    "app/ProtectionController.cpp", "app/ClientUpdateController.cpp",
    "app/ClientUpdateDiscoveryController.cpp", "app/QtUpdateFeedTransport.cpp",
    "app/WindowsUsersController.cpp", "app/ClientSignedUpdateRuntime.cpp",
    "app/ClientLifecycleComposition.cpp",
)
FROZEN_METHODS = {
    "startConnection": "d5fb3a04d5728bcab00c4ed4a71c0d8ba97ef4c772e8fac4f58f3359c4219de4",
    "performStart": "823e0dec0c30ad54202383f1da606d4c03a9d96d9c76e97b7d19a7286ed38a87",
    "stop": "256f8621a34e4aea5a347d2386c68851438929940726959d480a0c2852bb0160",
    "performStop": "152bb6d6444ca91f110d76d557bc003ebb3dfb26f4066495d9b070efd32fb23b",
    "retry": "71569c1bb42da9f4977213fa5683f55a51f6e1bc14453fa6de09a3f870e37c24",
    "performRetry": "c2912fcd56984fa1d3429a2f3ce741ecb9bfd283676534e7615e81858d808231",
    "queueCommand": "1a79eb4fea4ced2dd370f4edb5758ec2ea8fd386eebd3d7ea7b1dcab6b741be0",
    "applyQueuedStop": "8b7d19d30ea2d64ac24b9a847ccdeab51563f3ccef93513b4b2c1356266be1c4",
    "runPendingCommand": "6171dd917897b7e5e6bba9dcc23a06531035c91030345613c67318e65ae09243",
    "attemptAllowed": "938a76df4e6cf27f162f6d3b101f46c70fa85d3955c6a323639f882f5dd94d4b",
    "installCoreHooks": "38e39b3f499560d20af50ebb67e9444800358c78c31d0bb4323b928b15e314d8",
    "queueStandbyWork": "114b147ccfdd818cf0133206efda8812f9d3227d60987a0d87a91e1a0df41706",
    "beginServiceRecovery": "e43c314b8966552a553e9146567e1778d234fc3b073c6cdd98677fb5dca5e15e",
    "serviceRecoveryPending": "0c4a0d263e15a9a170dd8d8d9a0a3da5e26769d6aa5589418828e6d307bbd360",
    "reconcileServiceRecoveryObservation": "74b92eceecd1058003f32c6e18e2e8d53af907517519d3941f1c3c8721cec281",
    "captureInitialProtectionBaseline": "859a695c513040e83f31ed6ad8c5989f1f58cac97a54dcbd28bf19a63c519b1a",
    "reconcileObservedServiceRelease": "fbff9820fb1fa26658af99d35acf1e63f1c9c92535947d2f286f2de5b96f8b86",
    "reconcileServiceReleaseBeforeRecovery": "e7b9ba07e887fe0ade825621289c884c96620f2f9f140c0c309580b7122fc177",
    "adoptServiceReleaseSnapshot": "086c94f5c520f89c0e4efa2ef1b5a77ca656bf4a3d745e6e71403d77d1ca541e",
    "acceptNormalReconnectRelease": "df4a3a278d6c5196bd43dbdbc0342e15985b5358927d4674ed0baa391714f226",
    "applyReconnectObservation": "e9b6cf00bc8bea35079ffa545f66b11dc71dc796590bbe527cbf8c58eabdef0d",
    "cancelPendingServiceConnect": "ef8cc3439a89232df5e96bffb779cd257289b8861dbbd2d5e312bc4352d32c02",
    "confirmServiceStop": "d9c7cdee9a51f74dd935466c8a75fe42b53b9a08e202e28a4d4a74f635b2b1dc",
    "handleUnconfirmedServiceStop": "f6b20186e9bea1eda59ec174ae3dcad40696f104c74c5193a03af655b16c9452",
    "updateHealthPolling": "edd9c36f25855040a108b7ec27bd064b210405de4a69e9cbc8e39b8099d954fd",
    "pollHealth": "8c96f9d53afd3312ca595d79b300ac981c14a9ae9b256d3cff82ad06b787d7f4",
    "restageOwnLocalNetwork": "b27b3c02b9265c8fc861de45b22fd459a18afe0051188842655cffbbd936db10",
    "rejectOwnLocalNetworkRoutes": "46aa0a664cb28dffee7957115c6a02c08e082aadc6c832a037a180f3ea2bc592",
    "applyOwnLocalNetworkRoster": "f4800de97ef55a06e725957d29480fd331815c3f645f222fa5526d061afb9901",
    "retranslate": "1de4e86245cdc11d57f195bfd26edd264b91fa462d0ba862f11e11e5109d072c",
    "selectedPoolServerLabel": "114d246a61a69dab3aa201b59ca3675e54cd69c23b638ecf5bc9fa363f54010c",
    "activeRouteSummary": "13551e23956556ddb76a7fb2c48da39778f41319229d008fb9b1a31cbfc66afc",
    "protocolDisplayName": "86522b2443c0aa4bc7825b9837aee2736f9d05ace2b0f56c23d81c5684cf6593",
    "entryDisplayName": "94628d4a691f339c7d481ce72946fe8951c2b291d301e01b0aa54b169883b27f",
    "routeLabel": "cc965d5bca9a886c09a2eb71cee703400840085d6ad98494dd69e07c2daf2232",
    "activeProtocolName": "00a9e9cedc42d22ed2937268df2edb17ff553163af14779f72d307b600a496be",
    "standbyRouteSummary": "e98994bc01cbc143a76c19822193244c476dc4129beea87798b3c69902717ab6",
    "connectionProgress": "71a52ab94134df23b13e7394594e8c97b2bf0a4630f63d72826cf48c16374fbf",
    "tunnelPaths": "bb7805305e439635547a0750233a7851d4c86237d60c9671f9eef3948ecf2d9f",
    "startUnavailableReason": "edf83ff2f3bbdccfbe713a5c6d9f341d5c6c80794078d4977a7702ae09fcee65",
    "protectionRecoveryMessage": "aa44043301c4d099fa91173bc0d340499c36d8e5257e91c1ecb3b421345db1dd",
    "homeActionError": "ef6fb08d9e2c95140b03b706d60503560ea59033c097369b77120a8a3615a5ea",
    "entryServers": "aeb7e3d8353c76dfb9bdda75f6fdaa01b52a6b455ce351f363702730786094d0",
    "temporaryExitRegion": "eca0d4c3bbf26cc23a802bd3ee87796d5a160722f26be758b3cd3e1d7e35cbfe",
    "subscription": "2ef1f170acfd2a9de8463fcc3cbad390757feae65ce607129f035a507a57be76",
    "exits": "aacee74488cb1f0facb40c5b3d312134ba3f8a95491915733eecdd51968fee59",
    "unavailableProtocolMessages": "38ae60c82e39c75770ab9ba049b7e829e65b21f0d6d5ea5a16b91c05733bfd01",
    "serviceDisconnectError": "d7bb7c0bff732bff98b6af3a3b245bbdcdd01f288be720eb6616c08d0e539f71",
    "accessKeyInputGuidance": "b044ce60cd64215e51f9ebc620b1dcfb0e6c7ec21f836bc511044bc268ccdce6",
    "clientAccounts": "743c21a8c373f599b79ce3ed37e5021ce787624435278983b53822d308de8023",
    "countryName": "4dce220ae3367e0188410e7d1dce9d22e8e350c4dd69e87d7fb870e84fa1cd5d",
    "flagSource": "c6d14d4022bb75050e4186ce11452e85ba835f909f5cf5d5ad59e8801232eb8b",
    "openInstalledApps": "1337d3d5045b97c4f096e25979fd79896ca1c2be747d1ebfaf91208337a3e836",
    "backgroundApplication": "8639f9cc2d45b3335caaec721febcb7489dff34a3efeefd07d27f66ca5d38249"
}
PRESENTATION_METHODS = ['retranslate', 'selectedPoolServerLabel', 'activeRouteSummary', 'protocolDisplayName', 'entryDisplayName', 'routeLabel', 'activeProtocolName', 'standbyRouteSummary', 'connectionProgress', 'tunnelPaths', 'startUnavailableReason', 'protectionRecoveryMessage', 'homeActionError', 'entryServers', 'temporaryExitRegion', 'subscription', 'exits', 'unavailableProtocolMessages', 'serviceDisconnectError', 'accessKeyInputGuidance', 'clientAccounts', 'countryName', 'flagSource', 'openInstalledApps', 'backgroundApplication']
RECOVERY_METHODS = ['startConnection', 'performStart', 'stop', 'performStop', 'retry', 'performRetry', 'queueCommand', 'applyQueuedStop', 'runPendingCommand', 'attemptAllowed', 'installCoreHooks', 'queueStandbyWork', 'beginServiceRecovery', 'serviceRecoveryPending', 'reconcileServiceRecoveryObservation', 'captureInitialProtectionBaseline', 'reconcileObservedServiceRelease', 'reconcileServiceReleaseBeforeRecovery', 'adoptServiceReleaseSnapshot', 'acceptNormalReconnectRelease', 'applyReconnectObservation', 'cancelPendingServiceConnect', 'confirmServiceStop', 'handleUnconfirmedServiceStop', 'updateHealthPolling', 'pollHealth', 'restageOwnLocalNetwork', 'rejectOwnLocalNetworkRoutes', 'applyOwnLocalNetworkRoster']
# END FROZEN .42/A1 CODE-MOTION CONTRACT

if __name__ == "__main__":
    sys.exit(main())
