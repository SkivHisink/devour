pragma ComponentBehavior: Bound

import QtQuick

// Route choices shared by every screen that shows or changes them: the route
// card on Home, the Servers page and the Connection page. Non-visual and
// instantiated once by the application shell, so all of them read and write
// the same state. Nothing here is persisted; the controller owns what is
// actually applied.
QtObject {
    id: route

    property bool connectionLocked: false
    property bool catalogEnforced: false
    property bool catalogBusy: false
    property bool catalogReady: false
    property var catalogProtocols: []
    property var applicationController: null

    property string entryMode: "auto"
    property var poolCodes: []
    property string serverCode: ""

    // Route data exists only in the signed profile issued for the user's key,
    // whichever operator runs the Client API. Nothing is built in.
    readonly property var entryServers: {
        const revision = applicationController ? applicationController.translationRevision || 0 : 0
        return applicationController ? applicationController.entryServers : []
    }
    readonly property string profileExitRegion: applicationController
        ? applicationController.exitRegion
        : ""

    property bool exitPinned: false
    property int exitIndex: 0

    // Exits the operator lets this device switch between (GET /v1/exits).
    // When it offers none, the signed profile's single region is shown.
    readonly property var deviceExits: {
        const revision = applicationController ? applicationController.translationRevision || 0 : 0
        return applicationController ? applicationController.exits : ({ "available": false })
    }
    readonly property bool exitChoiceAvailable:
        deviceExits.available === true
        && deviceExits.options !== undefined && deviceExits.options !== null
        && deviceExits.options.length > 0
    // The plan may fix the route (a group plan does): entry and exit then
    // stay automatic and their controls only say so.
    readonly property bool planFixesEntry:
        deviceExits.available === true && deviceExits.chooseEntry === false
    readonly property bool planFixesExit:
        deviceExits.available === true && deviceExits.chooseExit === false
    readonly property int currentExitIndex: {
        if (!exitChoiceAvailable) {
            return -1
        }
        for (let index = 0; index < deviceExits.options.length; ++index) {
            if (deviceExits.options[index].code === deviceExits.current
                    && deviceExits.options[index].compatible !== false) {
                return index
            }
        }
        return -1
    }

    // Keep the original options index separate from the filtered picker list.
    // Reactive updates may replace the options before currentExitIndex updates.
    readonly property var currentExitOption: {
        if (!exitChoiceAvailable || currentExitIndex < 0
                || currentExitIndex >= deviceExits.options.length) return null
        const option = deviceExits.options[currentExitIndex]
        return option && option.code === deviceExits.current && option.compatible !== false ? option : null
    }

    // Country code and place name of the exit in use, for display.
    readonly property string currentExitRegion: currentExitOption
        ? currentExitOption.region : exitRouteConflict ? "" : profileExitRegion
    // Empty when the operator's label only repeats the country.
    readonly property string currentExitPlace: {
        const option = currentExitOption
        if (!option || !applicationController) return ""
        const revision = applicationController.translationRevision || 0
        const label = option.label || ""
        return label === applicationController.countryName(option.region)
            || label === applicationController.countryName(option.region, false)
            ? "" : label
    }

    // An operator-offered exit can be switched while connected (the switch
    // happens on the server); only a busy switch or the plan prevents it.
    readonly property bool exitSwitchEnabled:
        exitChoiceAvailable
        && deviceExits.busy !== true
        && !planFixesExit
        && exitOptions.some(option => option.code !== deviceExits.current)

    // Who decides the exit: "automatic", "preferred" or "required". A required
    // exit stays editable without a list, or it could not be given up.
    readonly property string exitMode: deviceExits.mode ? String(deviceExits.mode) : "automatic"
    readonly property bool exitModeAvailable: !ownServersOnly && !planFixesExit
        && deviceExits.mode !== undefined && (exitChoiceAvailable || exitMode === "required")
    // Only a service that names the exact exits can hold the device to one.
    readonly property bool requiredExitAvailable: {
        if (exitMode === "required") return true
        for (let index = 0; exitChoiceAvailable && index < deviceExits.options.length; ++index)
            if (deviceExits.options[index].exact === true) return true
        return false
    }
    // The refusal belongs to the route it was checked against.
    property string exitModeRefusedRoute: ""
    readonly property string exitModeRoute: [exitMode, deviceExits.current || "",
        selectedProtocolCatalogCode, protocolRouteContext].join("\n")
    readonly property bool exitModeRefused:
        exitModeRefusedRoute.length > 0 && exitModeRefusedRoute === exitModeRoute

    // Automatic compares the exits once, right after the user asks for it.
    readonly property bool choosingExit: exitProbe.running
    property ServerPing exitProbe: ServerPing {
        onRunningChanged: {
            if (!running && route.applicationController) route.applicationController.chooseAutomaticExit(results)
        }
    }

    property bool protocolPinned: false
    property int protocolIndex: 0
    property bool acceptedProtocolPinned: false
    property int acceptedProtocolIndex: 0
    property string acceptedProtocolCatalogCode: ""
    property var retainedProtocolOptions: []

    // Why the last protocol choice sent to the controller was refused (its
    // route error code), shared by every protocol picker: the picker snaps
    // back to the accepted protocol, so without it the refusal is silent.
    // The refusal belongs to the route the controller validated it against
    // (routeValidationContext: applied candidates, entry and exit
    // constraints, source). A newer choice, or another route, makes it stale
    // for good. A later controller event alone does not: the controller's
    // route error is shared by every attempt, so its clearing may belong to
    // an earlier one.
    property string protocolRejectionCode: ""
    property string protocolRejectionRoute: ""
    readonly property string protocolRouteContext: applicationController
        && typeof applicationController.routeValidationContext === "string"
        ? applicationController.routeValidationContext : ""
    readonly property string protocolRejection:
        protocolRejectionCode.length > 0 && protocolRejectionRoute === protocolRouteContext
            ? protocolRejectionCode : ""

    function rejectProtocolChoice(code) {
        protocolRejectionCode = code
        protocolRejectionRoute = protocolRouteContext
    }

    function clearProtocolRejection() {
        protocolRejectionCode = ""
        protocolRejectionRoute = ""
    }

    onProtocolRouteContextChanged: {
        if (protocolRejectionRoute !== protocolRouteContext) clearProtocolRejection()
    }

    // Source selection is owned by the application, never a QML draft.
    readonly property bool ownServersOnly: applicationController !== null
        && applicationController.poolSourceActive === true

    readonly property var exitOptions: {
        if (exitChoiceAvailable) {
            const options = []
            for (let index = 0; index < deviceExits.options.length; ++index) {
                const option = deviceExits.options[index]
                // A locked exit is listed on the Locations page only.
                if (option.locked === true || option.compatible === false) {
                    continue
                }
                options.push({
                    "code": option.code,
                    "label": option.label + " (" + option.region.toUpperCase() + ")"
                })
            }
            return options
        }
        return profileExitRegion.length > 0
            ? [{ "code": profileExitRegion, "label": profileExitRegion.toUpperCase() }]
            : []
    }

    readonly property var protocolOptions: [
        {
            "code": "wg",
            "catalogCode": "wireguard",
            "label": "WireGuard"
        },
        {
            "code": "amneziawg",
            "catalogCode": "amneziawg",
            "label": "AmneziaWG"
        },
        {
            "code": "xray",
            "catalogCode": "xray",
            "label": "VLESS / Reality"
        },
        {
            "code": "hysteria2",
            "catalogCode": "hysteria2",
            "label": "Hysteria2"
        },
        {
            "code": "openvpn",
            "catalogCode": "openvpn",
            "label": "OpenVPN"
        },
        {
            "code": "vmess",
            "catalogCode": "vmess",
            "label": "VMess"
        },
        {
            "code": "trojan",
            "catalogCode": "trojan",
            "label": "Trojan"
        },
        {
            "code": "shadowsocks",
            "catalogCode": "shadowsocks",
            "label": qsTr("Shadowsocks")
        },
        {
            "code": "vless_tls",
            "catalogCode": "vless_tls",
            "label": qsTr("VLESS + TLS")
        }
    ]

    readonly property var availableProtocolOptions: {
        if (!catalogEnforced) {
            return protocolOptions
        }
        if (!catalogReady) {
            return retainedProtocolOptions
        }
        const available = []
        for (let index = 0; index < protocolOptions.length; ++index) {
            const option = protocolOptions[index]
            if (containsCatalogProtocol(option.catalogCode)
                    || (protocolPinned && option.catalogCode === acceptedProtocolCatalogCode)) {
                available.push(option)
            }
        }
        return available
    }

    readonly property bool protocolCustomizationAvailable:
        !ownServersOnly && (!catalogEnforced
        || (catalogReady && availableProtocolOptions.length > 0))

    readonly property string catalogProtocolStatus: {
        if (!catalogEnforced) return ""
        if (catalogBusy && !catalogReady) return qsTr("Loading connection options…")
        if (!catalogReady || availableProtocolOptions.length === 0) {
            return qsTr("Connection options are unavailable. Try again later.")
        }
        return ""
    }

    readonly property string entrySummary: {
        if (ownServersOnly) {
            return applicationController.selectedPoolServerLabel
        }
        if (entryMode === "auto") {
            return qsTr("Automatic entry point")
        }
        if (entryMode === "server") {
            return serverLabel(serverCode)
        }
        return qsTr("Custom pool (%1)").arg(poolCodes.length)
    }

    // What the entry controls say about themselves, wherever they are shown.
    readonly property string entryStatusText: {
        if (entryServers.length === 0 && !ownServersOnly) {
            return qsTr("Available after activation")
        }
        if (planFixesEntry) {
            return qsTr("Automatic - set by your plan")
        }
        return entrySummary
    }

    // Changeable while connected too: Apply reconnects through the chosen
    // entries, like a protocol change.
    readonly property bool entryChoiceEnabled:
        !ownServersOnly
        && !planFixesEntry
        && entryServers.length > 0

    readonly property bool exitRouteConflict: deviceExits.error === "exit_route_conflict"
    readonly property string exitRouteConflictText: qsTr("Choose another entry point or protocol for this exit.")
    // Why a required exit keeps the VPN waiting.
    readonly property bool exitBlocked: exitModeAvailable && !!deviceExits.blocked
    readonly property string exitBlockedText: {
        if (!exitBlocked) return ""
        switch (deviceExits.blocked) {
        case "exit_replaced":
            return qsTr("Your provider moved this device to another exit point. The VPN waits for the required one.")
        case "exit_unavailable":
            return qsTr("The required exit point is unavailable now. The VPN waits for it.")
        case "protocol_unavailable":
            return qsTr("The required exit point has no suitable protocol now. The VPN waits for it.")
        case "profile_pending":
            return qsTr("Getting the addresses of the required exit point. The VPN connects by itself.")
        default:
            return qsTr("The required exit point cannot be checked yet. The VPN waits for the exit list.")
        }
    }
    // The operator may use another exit while the preferred one is down.
    readonly property string exitReplacementText: {
        if (!exitChoiceAvailable || planFixesExit || exitMode !== "preferred" || !currentExitOption
                || !deviceExits.chosenCode || deviceExits.chosenCode === deviceExits.current) return ""
        const chosen = deviceExits.options.find(option => option.code === deviceExits.chosenCode)
        return chosen ? qsTr("Your preferred exit point is %1. Traffic leaves through %2 now.")
            .arg(chosen.label).arg(currentExitOption.label) : ""
    }
    readonly property string exitSummary: {
        if (exitBlocked) return qsTr("Waiting for the required exit")
        if (exitRouteConflict) return qsTr("Exit not applied")
        if (ownServersOnly) return qsTr("Entry and exit: %1").arg(applicationController.selectedPoolServerLabel)
        if (currentExitOption) {
            return qsTr("Exit %1").arg(currentExitOption.label + " ("
                + currentExitOption.region.toUpperCase() + ")")
        }
        if (exitPinned && exitIndex >= 0 && exitIndex < exitOptions.length
                && exitOptions[exitIndex]) {
            return exitOptions[exitIndex].label
        }
        if (profileExitRegion.length > 0) {
            return qsTr("Exit %1").arg(profileExitRegion.toUpperCase())
        }
        return qsTr("Automatic exit point")
    }

    // Seconds since the current exit switch started; the service may take up
    // to two minutes while it moves the key on every server.
    readonly property int exitSwitchElapsed: applicationController
        && applicationController.exitSwitchElapsedSeconds !== undefined
        ? applicationController.exitSwitchElapsedSeconds : 0
    readonly property string exitSwitchBusyText: exitSwitchElapsed > 0
        ? qsTr("Switching the exit point... %1 s").arg(exitSwitchElapsed)
        : qsTr("Switching the exit point...")
    // The settled reason of a failed switch, in words the user can act on.
    readonly property string exitSwitchFailureText: {
        const error = deviceExits.error ? String(deviceExits.error) : ""
        if (exitRouteConflict) return exitRouteConflictText
        if (error === "required_exit_needs_service") {
            return qsTr("The required exit point cannot be changed until your provider's service is reachable.")
        }
        if (error === "request_in_progress") {
            return qsTr("The service was still switching the exit point when "
                        + "the wait ended. Check the exit again in a minute.")
        }
        return qsTr("The exit point could not be switched. Try again.")
    }

    // Status line of the exit choice, shared by the route sheet and the
    // Connection page.
    readonly property string exitStatusText: {
        if (ownServersOnly) return qsTr("The saved server is also your exit point.")
        if (exitChoiceAvailable) {
            if (exitRouteConflict && !deviceExits.busy) return exitRouteConflictText
            if (planFixesExit) {
                return qsTr("Automatic - set by your plan")
            }
            if (deviceExits.busy) {
                return exitSwitchBusyText
            }
            if (deviceExits.error && deviceExits.error.length > 0) {
                return exitSwitchFailureText
            }
            return qsTr("Where your traffic leaves the VPN. "
                        + "Switching keeps the connection up.")
        }
        return exitOptions.length === 0
            ? qsTr("Available after activation")
            : qsTr("Your exit point: %1")
                .arg(profileExitRegion.toUpperCase())
    }

    readonly property string protocolSummary: ownServersOnly ? qsTr("Protocol from saved key") : protocolPinned
        && protocolIndex >= 0 && protocolIndex < availableProtocolOptions.length
        && availableProtocolOptions[protocolIndex]
        ? availableProtocolOptions[protocolIndex].label
        : qsTr("Automatic protocol")

    readonly property string selectedProtocolCatalogCode: protocolPinned
        && protocolIndex >= 0
        && protocolIndex < availableProtocolOptions.length
        && availableProtocolOptions[protocolIndex]
        ? availableProtocolOptions[protocolIndex].catalogCode
        : ""

    // The current API does not expose a routing-mode control or observation.
    // Do not turn an unapplied local choice into a claimed connection state.
    readonly property string adaptiveSummary: qsTr("Routing managed by provider")

    readonly property bool lanVpnConnected:
        !Theme.mobilePlatform && applicationController !== null
        && applicationController.openVpnLanConnected === true

    readonly property bool lanVpnProtected:
        !Theme.mobilePlatform && applicationController !== null
        && applicationController.openVpnLanProtectionRetained === true

    readonly property bool lanVpnChecking:
        !Theme.mobilePlatform && applicationController !== null
        && applicationController.openVpnLanState === "checking"

    readonly property bool lanVpnAvailable:
        !Theme.mobilePlatform && applicationController !== null
        && applicationController.openVpnLanAvailable === true

    readonly property string lanVpnSummary: {
        if (Theme.mobilePlatform) return ""
        if (lanVpnConnected) {
            return qsTr("Local network tunnel connected")
        }
        if (lanVpnProtected) {
            return qsTr("Local network protection stays on")
        }
        if (lanVpnChecking) {
            return qsTr("Checking connection…")
        }
        if (!lanVpnAvailable) {
            if (applicationController !== null
                    && applicationController.openVpnComponentState === "legacy") {
                return qsTr("An older OpenVPN is installed. Open for details.")
            }
            return applicationController !== null
                && applicationController.openVpnLanError === "lan_unavailable"
                ? qsTr("Not installed on this computer - open to install")
                : qsTr("Local network tunnel is unavailable")
        }
        return qsTr("Configure a second tunnel for local networks")
    }

    readonly property string compactSummary:
        entrySummary
        + "  |  "
        + exitSummary
        + "  |  "
        + protocolSummary

    readonly property bool customized:
        entryMode !== "auto"
        || exitPinned
        || protocolPinned
        || ownServersOnly

    function serverLabel(code) {
        for (let index = 0; index < entryServers.length; ++index) {
            const server = entryServers[index]
            if (server.code !== code) {
                continue
            }
            const name = server.displayName && server.displayName.length > 0
                ? server.displayName
                : code.toUpperCase()
            return server.city && server.city.length > 0
                ? name + " - " + server.city
                : name
        }
        return code.toUpperCase()
    }

    function entryCodesForMode(mode, selectedPoolCodes, selectedServerCode) {
        if (mode === "pool") {
            return selectedPoolCodes
        }
        if (mode === "server" && selectedServerCode.length > 0) {
            return [selectedServerCode]
        }
        return []
    }

    // The controller owns the constraint on the signed plan; this only
    // mirrors a selection the controller accepted. Returns whether it did.
    function applyEntrySelection(mode, selectedPoolCodes, selectedServerCode) {
        const codes = entryCodesForMode(mode, selectedPoolCodes, selectedServerCode)
        if (applicationController
                && !(connectionLocked
                     ? applicationController.reconnectWithEntryPool(codes)
                     : applicationController.setEntryPool(codes))) {
            return false
        }
        entryMode = mode
        poolCodes = selectedPoolCodes
        serverCode = selectedServerCode
        return true
    }

    // Switches an operator-offered exit. A profile-only region has nothing to
    // switch on the server; its local pin is exitPinned/exitIndex.
    function selectExit(code) {
        if (!exitSwitchEnabled || !applicationController
                || code === deviceExits.current || !exitOptions.some(option => option.code === code)) {
            return
        }
        applicationController.selectExit(code)
    }

    function setExitMode(mode) {
        if (!applicationController || !exitModeAvailable) return
        const accepted = applicationController.setExitMode(mode)
        exitModeRefusedRoute = accepted ? "" : exitModeRoute
        if (!accepted || mode !== "automatic") return
        // Without hosts the delays the service reports are enough.
        const hosts = applicationController.automaticExitHosts()
        if (hosts.length === 0) applicationController.chooseAutomaticExit({})
        else if (exitProbe.available) exitProbe.measure(hosts)
    }

    function containsCatalogProtocol(code) {
        for (let index = 0; index < catalogProtocols.length; ++index) {
            if (catalogProtocols[index] === code) {
                return true
            }
        }
        return false
    }

    function applyManagedProtocolPin() {
        if (!applicationController || ownServersOnly) {
            return true
        }
        const applied = applicationController.setManagedProtocolPin(
            selectedProtocolCatalogCode)
        if (applied) {
            acceptCurrentProtocolChoice()
        } else {
            restoreAcceptedProtocolChoice()
        }
        return applied
    }

    function acceptCurrentProtocolChoice() {
        acceptedProtocolCatalogCode = selectedProtocolCatalogCode
        acceptedProtocolPinned = protocolPinned
        acceptedProtocolIndex = protocolIndex
        clearProtocolRejection()
    }

    // Points the choice at the protocol of the live tunnel when it is offered.
    function selectProtocolInUse() {
        const active = applicationController
            && typeof applicationController.activePublicProtocol === "string"
            ? applicationController.activePublicProtocol : ""
        if (active.length === 0) return
        for (let index = 0; index < availableProtocolOptions.length; ++index) {
            if (availableProtocolOptions[index].catalogCode === active) {
                protocolIndex = index
                return
            }
        }
    }

    function restoreAcceptedProtocolChoice() {
        protocolPinned = acceptedProtocolPinned
        protocolIndex = acceptedProtocolIndex
    }

    // While connected (or connecting) a different protocol is applied at once by
    // reconnecting through it. Pinning the protocol already in use, or dropping
    // the pin, keeps the tunnel. Otherwise the choice waits for the next Start.
    function protocolChoiceChanged() {
        if (ownServersOnly) return false
        if (applicationController && connectionLocked) {
            // The reconnect pumps a nested loop in which another choice may
            // be refused and restored: accept exactly the choice that was sent.
            const pinned = protocolPinned
            const index = protocolIndex
            const applied = applicationController.reconnectWithProtocol(
                selectedProtocolCatalogCode)
            if (applied) {
                protocolPinned = pinned
                protocolIndex = index
                acceptCurrentProtocolChoice()
            } else {
                restoreAcceptedProtocolChoice()
                rejectProtocolChoice(
                    typeof applicationController.routePreferenceError === "string"
                    ? applicationController.routePreferenceError : "")
            }
            return applied
        }
        // Not connected: the choice waits for the next Start, so an older
        // refusal no longer describes it.
        clearProtocolRejection()
        return true
    }

    // Keep only selections the current signed plan still offers.
    onEntryServersChanged: {
        const codes = entryServers.map(server => server.code)
        poolCodes = poolCodes.filter(code => codes.indexOf(code) >= 0)
        if (serverCode.length > 0 && codes.indexOf(serverCode) < 0) {
            serverCode = ""
        }
        if ((entryMode === "pool" && poolCodes.length === 0)
                || (entryMode === "server" && serverCode.length === 0)) {
            entryMode = "auto"
        }
    }

    onExitOptionsChanged: {
        if (exitIndex >= exitOptions.length) {
            exitIndex = 0
        }
        if (exitOptions.length === 0) {
            exitPinned = false
        }
    }

    onAvailableProtocolOptionsChanged: {
        if (catalogReady) retainedProtocolOptions = availableProtocolOptions.slice()
        if (protocolPinned && acceptedProtocolCatalogCode.length > 0) {
            for (let index = 0; index < availableProtocolOptions.length; ++index) {
                if (availableProtocolOptions[index].catalogCode === acceptedProtocolCatalogCode) {
                    protocolIndex = index
                    acceptedProtocolIndex = index
                    return
                }
            }
        }
        if (!protocolPinned && availableProtocolOptions.length === 0) {
            protocolPinned = false
            protocolIndex = 0
            acceptCurrentProtocolChoice()
        } else if (!protocolPinned && protocolIndex >= availableProtocolOptions.length) {
            protocolPinned = false
            protocolIndex = 0
            acceptCurrentProtocolChoice()
        }
    }

    // An optional catalog may expire or temporarily omit a protocol. Only
    // the signed connection profile/controller can invalidate its hard pin.
}
