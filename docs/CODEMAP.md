# Devour code map

A navigation map for engineers and AI agents. Start here, then open the anchored files. Do not read the large files end to end: `ClientOrchestrator.cpp` is about 7k lines and `src/agent/windows/` is about 90k.

Line numbers are a snapshot of the 0.5.25 working tree (2026-12-01). They drift, so search for the identifier when a line does not match.

## Process model (Windows)

```
Devour.exe (Qt GUI, user)  ──named pipe \\.\pipe\Devour.VpnAgent.v1 (+ lanes)──►  DevourVpnAgent (service, LocalSystem)
devour-cli → Devour.exe command mode                                              ├─ WireGuardNT (wireguard.dll, in-process)
devour-clientd (opt-in console daemon, user) ─────────────────────────────────►   ├─ AmneziaWG tunnel DLL (separate demand-start SCM service)
                                                                                    ├─ Xray / Hysteria2 / OpenVPN (child processes + wintun)
                                                                                    └─ WFP, routes, NRPT/DNS, journals, diagnostics
```

- The GUI is unprivileged. The agent owns credential decryption, WFP, routes, DNS, journals and the engines (ADR 0005, ADR 0008).
- The pipe base name comes from `HKLM\SOFTWARE\Devour\VpnAgent\PipeName`, defaulting to `Devour.VpnAgent.v1`. It is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a protected DACL allowing SYSTEM plus the allowed user SIDs. Callers are admitted by SID, image SHA-256 and runtime trust.
- Each lane is its own server thread (`AgentServiceMain.cpp` ~2682):

  | Lane | Commands served |
  |---|---|
  | primary | all |
  | `-protection` | 24 and 28 only (owner Stop) |
  | `-protection-mode` | 0, 40, 25 |
  | `-cancel` | 32 |
  | `-lan` | 0, 9–12 |

- Wire format: fixed CBOR arrays in a 4-byte big-endian frame. Each exchange is a hello/finish, then the request/response, then a request-ID-bound ACK and a receipt. The protocol version is **6** (`LocalAgentProtocolVersion`); the specs are `contracts/local-agent-cbor-v1..v6.md`.
- **Emergency maintenance verbs** of the agent binary (`agent/windows/AgentServiceMain.cpp` `wmain`): `--recover-owned-protection`, `--remove-owned-wfp-policy`, `--retire-owned-userspace-adapter`, `--watch-openvpn-parent`.
- Linux: the root daemon `app.devour.client.Agent1` on the system bus (`Exchange`, `Acknowledge`, `ConnectAdmission`, `RetryStartupRecovery`), with a polkit action per command. There is also `app.devour.client.NetworkRestore1`. Mobile runs the agent in-process (`src/agent/mobile/`).

## Client side (unprivileged GUI)

### Layering

| Layer | Key class / entry | Location |
|---|---|---|
| QML shell | `ApplicationWindow`: tabs, tray, auto-connect, quit | `qml/App.qml` |
| Composition root | `main()`. It builds the factories and `ApplicationController`, then loads `Devour/App` | `app/main.cpp` (`main` ~338, controller ~427, QML initial properties ~845, `loadFromModule` ~893) |
| QML surface | `ApplicationController : ClientOrchestrator`. It holds the Q_PROPERTYs and translated text, and delegates to `RuntimePresentationView` | `app/ApplicationController.h`, `src/client_runtime/RuntimePresentationView.h` |
| Satellite controllers owned by the orchestrator | `ClientLifecycleController` (enrollment, profile, catalog worker), `ProtectionController`, and the Diagnostics, Metadata, Subscription, Devices, LocalNetwork and Update controllers | `src/client_runtime/ClientOrchestrator.h` (members ~850), `app/ClientLifecycleController.h`, `app/ProtectionController.h` |
| Satellite controllers owned by `main` | `SplitTunnelController`, `RoutingRulesController`, `AppPreferences`, `KeyPoolController` | `app/main.cpp` ~514–721 |
| Orchestrator | `ClientOrchestrator` (namespace `devour::app`) | `src/client_runtime/ClientOrchestrator.{h,cpp}` |
| Failover core | `failover::FailoverController`, held as `core_`. Built by `rebuildCore()`; hooks set in `installCoreHooks()` | `src/failover/FailoverController.{h,cpp}` |
| Agent adapter chain | `RuntimeIntentTunnelAgent` wraps `ResponsiveTunnelAgent`, which runs pipe calls off the UI thread, which wraps `configuredAgent_` | `src/client_runtime/ClientOrchestratorRuntimeIntent.cpp` (~359), `app/ResponsiveTunnelAgent.h`, `src/failover/SingleTunnelAgentAdapter.h` |
| Agent client | `OwnedLocalAgentVpnAgent` wraps `agent::LocalAgentVpnAgent`, which wraps `WindowsNamedPipeAgentClient` | `app/ClientLifecycleComposition.cpp` (`makeAgentClient` ~58), `src/agent/LocalAgentVpnAgent.h`, `src/agent/windows/WindowsNamedPipeAgent.cpp` |
| Wire | `enum class LocalAgentCommand` | `src/agent/LocalAgentWire.h` |

These modules are **not on the shipped GUI path**:
- `ClientOrchestrator::configureRuntimeIntent`, the "admitted-runtime composition";
- `src/control/` (ClientControlServer/Client, CommandCatalog), `RuntimeCommands.h` and `OperationAdmission.h`. These serve the runtime and CLI frontends;
- `src/presentation/TranslationService`, which only the TUI uses;
- `src/traffic/TrafficCounterIdentity.h`, which is only a counter-provenance struct.

### Connection state (client)

Enums in `src/failover/FailoverTypes.h`. The raw values are what `connection_state_changed`, `primary_ready_notification` and `automatic_stop` log.

| Enum | Values |
|---|---|
| `ConnectionState` | 0 Disconnected, 1 Selecting, 2 Connecting, 3 Online, 4 Degraded, 5 Switching, 6 CoolingDown, 7 **OfflineProtected** |
| `ProtectionState` | 0 Unprotected, 1 Protected, 2 DegradedProtected, 3 InvariantUnknown |
| `StandbyState` | 0 Unsupported, 1 Unavailable, 2 Preparing, 3 Ready, 4 Promoting, 5 Failed |
| `PathState` | Preparing, Ready, Active, Draining, Failed, Stopped |

Two other events use **different enums under the same field name**. `tunnel_route_selected`, and the agent-side events, log `LocalAgentConnectionState`: 1 Disconnected, 2 Connected, 3 CleanupRequired (`src/agent/LocalAgentContract.h`). The agent's `protection_state` is a `ProtectionPhase`.

`ClientOrchestrator::connectionState()` (~1552) is a string overlay. The first matching rule wins:

1. `StoppedWithCleanupPending`: `desktopOwnerStopCleanupPending_` is set.
2. `Stopping` or `StopUnconfirmed`: `desktopOwnerStopPending_` is set.
3. `Disconnected`: `pendingNormalReconnectRelease_` is set.
4. `ForeignVpn`: the connection is requested, `otherVpnName_` is set, and the client is not online.
5. `OfflineProtected`: `serviceStopProtectionRetained_` is set and there is no active candidate.
6. `Paused` or `OfflineProtected`: `serviceProtectionSuspended_` is set.
7. Otherwise `connectionStateName(core_->state())`.

Related functions:
- `canStart()` takes the `startBlockers()` bitmask (~1825): 1 reset busy, 2 pool pending, 4 stopping, 8 discovery pending, 16 service session present, 32 suspended/cleanup, 64 retained protection, 128 policy restricted, 256 awaiting agent, 512 state ≠ Disconnected, 1024 protection ≠ Unprotected, 2048 own-LAN restage.
- `canRetry()` is true only in OfflineProtected, CoolingDown, or a retained-protection state.

The Home page (`qml/pages/HomePage.qml`) works like this:
- `displayState` is `"Connecting"` while `busy` or `reconnecting` (`automaticReconnectSeconds >= 0`). Otherwise it is `connectionState`.
- `stateBadge`:

  | displayState | Badge |
  |---|---|
  | Connecting | CONNECTING |
  | Online | CONNECTED |
  | Degraded | UNSTABLE |
  | ForeignVpn, CoolingDown | WAITING |
  | OfflineProtected | **BLOCKED** |
  | anything else | OFF |

- `statusTitle` and `statusDetail` derive the text. Colours come from `qml/theme/Theme.qml` `stateColor()`.

### Flows

**Connect**
1. `ConnectionButton.onClicked` (`HomePage.qml` ~393) calls `start()` (`ClientOrchestrator.cpp` ~2960), which calls `startConnection(true)`.
   - On the desktop it persists the intent first.
   - It records `connection_command` 1.
   - It is refused until initial service discovery finishes.
2. `performStart()` (~3030) runs the protection baseline, the policy and exit gates, and the foreign-VPN gate. It bumps `++requestGeneration_`, calls `core_->connect()`, then `pollHealth()` and `publishConnectionChange()`.
3. `FailoverController::connect()` calls `establishTunnel()`. That does `agent_.prepare` or `prepareForRecovery`, then `agent_.activate`.
   - Before each attempt, the attempt gate `ClientOrchestrator::attemptAllowed()` is checked.
   - `InitialConnectAttemptLimit = 3`.
   - The connect grace comes from `policy.connectGrace` (ADR 0012).
4. `LocalAgentVpnAgent` (prepare ~743, activate ~1137, connect ~456) sends wire `ConnectSession = 3` over the named-pipe client.
5. The agent itself is bound to the profile in `updateConfiguredProfile()` (~6048), which calls `vpnAgentFactory_(profile)`.

**Owner Stop**
1. `stop()` (~3139) sets `setDesktopOwnerStopPending(true)`, clears the intent and records `connection_command` 2. On the desktop it calls `performStop()`.
2. The pending flag is persisted in QSettings `runtime/desktopOwnerStopPending`: `true`, `"cleanup_accepted"` or `"stop_acknowledged"`.
3. `performStop()` has a budget of `DesktopOwnerStopExchangeBudget = 7s` (~105).
   - `dispatchBoundedAgentWork` runs the work on a detached thread and polls every 10 ms. On the deadline it completes with an empty outcome.
4. `serviceOwnerStopWork` (~3420) does the agent exchange:
   - `protectionStatusForOwnerRelease()` with a 500 ms budget (`WindowsNamedPipeBudget.h`);
   - then `mutateProtection(Release)`, up to 3 tries with 250 ms waits on StaleGeneration or MachineBusy.
   - **The owner-stop proof** is `released.lastOwnerStop == released.generation`.
   - `cleanupAccepted` is set on CleanupRequired, DurableWriteRequired or RecoveryRequired.
   - "Confirmed" requires `internetReleaseProven()` (~168).
   - Legacy services use Disconnect → Release → SessionStatus instead.
5. The Release mutation travels on a separate pipe lane, the `-protection` suffix (`WindowsNamedPipeAgent.cpp` ~2425). Other lanes are `-cancel` and `-protection-mode`. Admission to the ordinary queue logs `connect_phase` op 786.
6. The outcome:
   - `completeServiceStopConfirmation` (~4486) logs `connection_command` 2 with the stage, `success`, `agent_error` and `protection_error`.
   - On success it calls `finishServiceStop` (~4550).
   - Otherwise `handleUnconfirmedServiceStop` (~4583) runs.
7. Every teardown path in `FailoverController` returns early when `serviceOwnerStopRequested()` (set via `setServiceOwnerStopProbe`) is true.
8. On a restart with a Stop still pending, `enableDesktopConnectionIntent` reloads the flag. Then `retryConnectionIntent` and `refreshPendingDesktopOwnerStop` (a bounded 1 s protection status) settle it.

**Quit / close**
- Closing the window hides it to the tray (`App.qml` `onClosing`). This is not a Stop.
- Quit, from the tray "Quit" or the Settings row `quitApplicationRow`, calls `quitApplication()`.
  - On Windows, `main.cpp` (~703) routes it to `quitDevour()` (`ClientOrchestrator.cpp` ~3369). `quitDevour()` stops when a connection is requested, an intent is saved, or `canDisconnect()`.
  - The process exits at once, unless `stopping()`; then it exits when the Stop finishes.
- The tray also has "Disconnect" (`stop()`) and "Lift blocking" (`releaseOwnedProtection()` / `recoverOwnedProtection()`).

**Connect on start**
- The setting is `app/connectOnStart`.
- `tryAutoConnect()` (`App.qml` ~269) is a one-shot. It bails when `stopping` or `StoppedWithCleanupPending`, and honours `suppressAutoConnect` (set right after install).
- It waits up to 15 s for the saved protocol restore, then calls `applyManagedProtocolPin()` and `start()`.

**GUI restart adoption**
1. `enableDesktopConnectionIntent()` loads `runtime/desktopConnectionIntent` = `{profile, device, poolKey, machine, generation}`.
2. `setSessionControlClientFactory` starts `startServiceSessionDiscovery`, then `refreshServiceSession()` (~4094). That reads Capabilities, SessionStatus and ProtectionStatus off the UI thread.
3. The intent is restored only if the owner did not stop it.
4. It adopts through `adoptServiceSession(...)`, then `FailoverController::adoptServiceOwnedSession()`.
5. `initialServiceDiscoveryFinished_` clears start blocker 8.

**Failover**
- The loop: `ClientOrchestrator::pollHealth` → `FailoverController::pollHealth` → `onHealthSample`.
- The decision ladder runs in this order:
  1. ThresholdHold
  2. VetoBlocked
  3. DwellHold
  4. warm promote (`maybePromoteReadyStandby`)
  5. BudgetBlocked
  6. **ColdSwitch**: state Switching, then `tearDownActiveTunnel(ColdSwitch, true)`
  7. a full budget ends in `finishTerminalFailure(BudgetExhausted)`.
- `finishTerminalFailure` ends in **OfflineProtected if the kill switch is on**, otherwise in Disconnected. Then it calls `scheduleAutomaticRecovery`.
- Logged codes:
  - `route_switch_decision`: `operation` = `SwitchReason` (0 None, 1 PeerRxStall, 2 HardFailure, 3 NativeUnauthenticated, 4 ConsecutiveFailures, 5 PromotedPathTimeout, 6 ConfirmedProbeFailure, 7 CorroboratedPeerSilence, 8 PreferredPrimaryRecovered).
  - `switch_decision` = `SwitchDecision` (1 Promote, 2 ColdSwitch, 3 ThresholdHold, 4 DwellHold, 5 BudgetBlocked, 6 VetoBlocked, 7 ProbePending, 8 RetainLive, 9 StatisticsUnknown, 10 ReserveUnavailable, 11 EgressProofHold, 12 PromotionCommitted, 13 PromotionFailed, 14 ColdCandidate, 15 PromoteWithNativeEvidence, 16 PromotedEgressVerified, 17 PromotedEgressFailed, 18 RepeatedEgressFailure).
  - `automatic_stop`: `AutomaticStopReason` (0 None, 1 ColdSwitch, 2 BudgetExhausted, 3 PolicyVeto, 4 ForeignVpn, 5 NetworkUnavailable, 6 NetworkChanged, 7 CandidateExhaustion, 8 Replacement, 9 Cancelled).
- **Foreign VPN** (Windows):
  - `foreignVpnCarryingInternet()` (~5728) reads `GetIpForwardTable2`, skips the owned adapters, and uses `src/agent/ForeignVpnClassifier.h`.
  - It is checked in `performStart` and `attemptAllowed`, and on detection `FailoverController::onForeignVpnDetected` runs.
  - The UI state is `ForeignVpn`. The Home `displayState` override for `reconnecting` hides it behind "Connecting / Reconnecting…".

**Warm reserve (client)**
- Prepare: `publishPrimaryReadyAndMaintainStandby` → `requestStandbyMaintenance` → `ClientOrchestrator::queueStandbyWork` (~5037; deferred, fenced on request, profile, pool and core epoch) → `runDeferredStandbyWork` → `sustainStandbyPool` → `agent_.prepareStandby`.
- Drop: `tearDownStandbyTunnel`.
- Promote: `maybePromoteReadyStandby` → `agent_.promoteStandby`.
- Wire: PrepareStandby 15, StandbyHealth 16, PromoteStandby 17, DropStandby 18, StandbyHealthProof 35.

**Routing rules**
1. `RoutingRulesPage.qml` calls into `RoutingRulesController::commit` (`app/RoutingRulesController.cpp`).
2. Then `requestPublication`, `settlePublication`, `publish`.
3. Then `SplitTunnelController::publishRoutingRules` (`app/SplitTunnelController.cpp` ~1139).
   - Connected, with `liveRoutingRulesAvailable`: `setSplitTunnelPolicy` (wire **13**).
   - Disconnected: admission via `makeSplitTunnelPolicyAdmission`.
- Rules also ride every Connect (`setConnectionSplitTunnelPolicy`).
- There is a CLI entry, `--apply-routing-rules`, in `main.cpp`.

**Traffic journal**
- `TrafficJournalPage.qml` ↔ `RoutingRulesController::pollJournal` → wire `TrafficJournal = 41`, on a separate pipe client.
- Agent retention is 15 min with an entry cap (`src/agent/TrafficJournal.h`).

**Access key, enrollment, trust**
1. `ActivationPage.qml` → `ClientOrchestrator::activateWithAccessKey` → `ClientLifecycleController::activate`.
2. → `ConfiguredClientLifecycleRuntime::activate` (`app/ConfiguredClientLifecycleRuntime.cpp`, 30 s deadline).
3. → `client::EnrollmentLifecycle` → `QtNetworkClientApi` (ADR 0004).
- Trust: `ProfileLifecycle` → `TrustedManifestCache` (`src/profile/ManifestCache.h`) → `ManifestTrustService::accept` (`src/profile/ManifestTrust.h`). Rollback and equivocation are checked through `IManifestVersionStore`, which on Windows is DPAPI-backed. Manifest schemas 1 and 2 are accepted.
- Storage: `%LOCALAPPDATA%\Devour\Devour\client\` holds `accounts.json` and `accounts\<id>\`.
- The control-operation journal follows ADR 0009 (`src/client/ClientControlOperationJournal.h`).

### Client diagnostics

| Event | Emitter |
|---|---|
| `connection_command` | 1 Start, 2 Stop request/outcome (operation = stage 1–4), 3 Retry, 4 Cancel. All in `ClientOrchestrator.cpp` |
| `connection_state_changed`, `primary_ready_notification`, `route_switched` | `ClientOrchestrator.cpp` (~6837–7047) |
| `route_switch_decision`, `automatic_stop` | `FailoverController.cpp` (`recordSwitchDecision`, `recordAutomaticStop`) |
| `standby_transition` | pipe client `WindowsNamedPipeAgent.cpp`; agent `WindowsWireGuardSession.cpp` |
| `connect_phase` op 785 | the owner-release / protected-reconnect status observation (`queueReleaseObservation`, `consumeReleaseObservation`) |
| `connect_phase` op 786 | pipe ordinary-queue admission: substep 0 admitted, 1 refused, 2 cancelled; the `command` field is the request command |
| `api_request_started` / `tunnel_route_selected` / `api_request_result` / `api_udp_diagnostics` | `src/client/QtNetworkClientApi.cpp`, `app/ConfiguredClientLifecycleRuntime.cpp` |
| `process_started` / `process_stopping` | `app/DesktopDiagnostics.cpp` |

- The event and field name tables are in `src/diagnostics/DiagnosticLog.cpp` (~50–111).
- Size limits are 32 MiB trace and 8 MiB decisions, with 3 rotations.
- Files live under `%LOCALAPPDATA%\Devour\Devour\diagnostics\`:
  - `diagnostic-current.jsonl` and `-1..3`;
  - `diagnostic-decisions-current.jsonl` and `-1..3`;
  - `diagnostic-client-N-*` when a second client holds slot 0;
  - crash dumps `crash-*.dmp`.
- The decisions series keeps `automatic_stop`, `connection_command`, `lan_dns_decision`, `protection_release`, `route_switched`, `route_switch_decision`, `route_withdrawal` and `standby_transition`.
- QSettings keys (HKCU\Software\Devour\Devour): `runtime/desktopConnectionIntent`, `runtime/desktopOwnerStopPending`, `app/connectOnStart`, `app/startInTray`, `route/tunnelProtocol`, `app/language`.

### QML map

| File | Purpose |
|---|---|
| `qml/App.qml` | Window, three tab stacks, tray loader, `RouteSettings`, auto-connect, quit |
| `qml/theme/Theme.qml`, `Diagnostics.qml` | Palette and `stateColor()`; lifecycle error codes → user sentences |
| `pages/HomePage.qml` | Badge, title and detail, power button, route card, reserve line, traffic, subscription |
| `pages/SettingsPage.qml` | Settings root: one `NavigationRow` per page, plus Quit |
| `pages/ActivationPage.qml` | Keys tab: access key, recover, saved keys, pairing, offline profile, sign-out |
| `pages/ApplicationSettingsPage.qml` | Launch at sign-in, connect on start, tray, language, diagnostics, protection panel, devices, update, reset |
| `pages/ConnectionPage.qml` | Protocol, adaptive routing, OpenVPN LAN tunnel, custom servers |
| `pages/LocationsPage.qml` / `ServersPage.qml` | Exit selection / entry selection and the key pool |
| `pages/SplitTunnelingPage.qml` | Site and application split tunnelling |
| `pages/RoutingRulesPage.qml` / `TrafficJournalPage.qml` | Device routing rules / "where does my traffic go" journal |
| `pages/LocalNetworkPage.qml`, `AboutPage.qml` | Local networks; version and problem report |
| `pages/PrivacyPage.qml`, `components/PrivacyNotice.qml` | Privacy policy from `docs/PRIVACY*.md`; data notice before first use on iOS |
| `components/ConnectionButton.qml` | Power button; its accessible name tracks the state |
| `components/TrayIcon.qml` | Tray: Open, Disconnect, Lift blocking, Quit |
| `components/ProtectionPanel.qml`, `ProtectionModeChoice.qml` | Protection, pause, mode |
| `components/RouteSettings.qml`, `RouteProtocolSettings.qml` | Shared route state, protocol pin |
| other components | Dialogs (offline profile, OpenVPN LAN, custom server, self-hosted install, report), update notice and panel, devices, pairing, Windows users, plus the `App*` primitives |

UI automation names:
- Tabs: `homeTab`, `settingsTab`, `keysTab`.
- Home: `connectionButton`, `homeStatusTitle`, `homeStatusDetail`, `routeCardDetail`, `standbyStatus`, `trafficStatistics`.
- Button accessible names: "Start VPN", "Stop VPN", "Stopping VPN", "Cancel connection", "Retry connection", "Starting VPN", "VPN runtime unavailable", "Finish activation", "Enter access key".
- Settings: `applicationSettingsRow`, `routingRulesSettingsRow`, `quitApplicationRow` ("Quit Devour, Close the app completely"), `connectOnStartRow`, `protectionPanel`.
- Routing rules: `routingRulesToggle`, `routingRulesJournalRow`, `trafficJournalList`.

## Agent side (privileged)

Abbreviations: **WNPA** = `src/agent/windows/WindowsNamedPipeAgent.cpp`, **WPC** = `src/agent/windows/WindowsProtectionCoordinator.cpp`, **WWGS** = `src/agent/windows/WindowsWireGuardSession.cpp`, **ASM** = `agent/windows/AgentServiceMain.cpp`.

### Wire commands (`enum class LocalAgentCommand`, `src/agent/LocalAgentWire.h`)

Windows dispatch is in layers:
1. `WindowsNamedPipeAgentServer::handle` (WNPA ~2961): lane, split and routing-rule pre-checks.
2. Protection-scoped commands go through `WindowsProtectionCoordinator::handle` (WPC ~1969).
3. Everything else goes to `handleLegacy` (WNPA ~3368).

Linux dispatch is `LinuxVpnAgentBackend::handleRequest`.

| # | Command | Windows handler |
|---|---|---|
| 0 | Capabilities | WNPA `handleLegacy` |
| 1 | StageProfile | WNPA (decrypt `decryptStage`) |
| 2 | EncryptionIdentity | WNPA |
| 3 | ConnectSession | split/rules pre-checks → WPC (ConnectIntent) → WWGS `connect` |
| 4 | DisconnectSession | WPC → WWGS `disconnect` |
| 5 / 6 | SessionStatus / SessionHealth | WWGS `status` / `health` |
| 7 | ReleaseProtection | WPC → WWGS `releaseProtection` |
| 8 | GetTunnelRoute | WWGS |
| 9–12 | OpenVPN LAN connect/disconnect/status/release | `-lan` lane |
| 13 | SetSplitTunnelPolicy (live routing rules) | WNPA, inside coordinator admission |
| 14 | ExtensionCapabilities | WWGS |
| 15 / 16 / 17 / 18 | PrepareStandby / StandbyHealth / PromoteStandby / DropStandby | WWGS `prepareStandby` / `standbyHealth` / `promoteStandby` / `dropStandby` |
| 19–23 | Connection diagnostics | `src/agent/ConnectionDiagnosticContract.cpp` |
| 24 | ProtectionStatus | WPC (fast path; owner lane) |
| 25 / 26 / 27 / 29 | SetProtectionMode / Pause / Resume / ReattachProtectionOwner | WPC (`ProtectionOperation = cmd − 24`) |
| 28 | **ReleaseOwnedProtection** (owner Stop) | WPC `releaseOwnerFast` |
| 30 / 34 | CounterHealth / EgressHealth | WNPA |
| 31 | UpdatePrepare | WNPA |
| 32 | CancelConnect | `-cancel` lane |
| 33 | EgressProofCapabilities | WNPA |
| 35 | StandbyHealthProof | WNPA |
| 36 / 37 | Split / ApplicationSplit capabilities | WNPA |
| 38 | StageLocalKeys | WNPA |
| 39 | DisconnectProtected | WPC |
| 40 | ReconnectProtectionStatus | WNPA → WPC |
| 41 | TrafficJournal | WNPA |
| 42 | LiveRoutingRulesCapabilities | WNPA |

Per-command deadlines come from `localAgentCommandHorizon` (`src/agent/windows/WindowsNamedPipeBudget.h`).

### Key Windows components

**Session (`WindowsWireGuardSession`, WWGS)**
- It serves every protocol through `adapterForCandidate`.
- Entry points: `connect`, `disconnect`, `releaseProtection`, `recover`, `status`, `health`, `acknowledge`.
- The connect watchdog is `armConnectWatchdogLocked` / `evaluateConnectWatchdog` / `terminateConnectLocked`. It emits `deadline_expired` 13 when it consumes a Stop cancel.

**Warm reserve**
- WWGS `prepareStandby` (async `createStandby`, readied by `reconcileStandbyWorkerLocked`), `promoteStandby` and `dropStandby`.
- Journal: `WindowsWireGuardStandbyJournal.h`.
- Policy: `WindowsWarmStandbyPolicy` (`WindowsWireGuardSession.h`).

**Protection coordinator (`WindowsProtectionCoordinator`, WPC)**
- The machine-wide protection authority. Entry points: `handle`, `tick` (1 s timer plus wake), `applyLocked`, `persistAndRunEffectsLocked`, `releaseOwnerFast`, `retryOwnerReleaseCleanupLocked`, `stopForService`.
- The pure reducer is `reduceProtection` (`src/agent/ProtectionState.cpp`).
- The native side is `WindowsProtectionRuntime`: `admitUserCommand`, `stopAllAndProveClean`, `releaseOwnedGuard`.
- The effective mode defaults to **NoBlocking** unless Normal was explicitly chosen or Strict is set (`effectiveProtectionMode`, `ProtectionState.cpp`). In NoBlocking `setBlockingEnabled(false)`.

**WFP leak guard**
- `WindowsWireGuardWfpLeakGuard`: `armAndObserveGlobalGuard`, `interruptBlockingOpenOnly`, `observeProtectionPolicy`.
- `WindowsSystemWfpNativeApi`: `removeOwnedBlocksForOwnerRelease`.
- Contract: `contracts/windows-wfp-leak-guard-v1.md`.

**Network policy**
- `WindowsWireGuardNetworkPolicy`: `prepare`, `commit`, `rollback`, `release`, plus standby variants.
- `applyRoutingRulesLocked` applies static routing rules and steers DNS answers. The separate `MaximumWindowsRoutingRuleHosts` limit caps DNS-learned hosts at 512.

**Routing rules and DNS**
- `WindowsWireGuardRoutingRules::compile`.
- `WindowsNativeDnsSupervisor` (`synchronize`, `disarm`, `interrupt`).
- Related: `WindowsInverseDns*` (the 127.0.0.1 NRPT listener for site rules), `WindowsProfileDnsPolicy`, `WindowsLanDns`.

**IP Helper**
- `WindowsWireGuardIpHelperApi` over `WindowsSystemIpHelperNativeApi`.
- Bypass-route recovery: `recoverJournaledBypassRoutes`.

**Journals**
- Session: `WindowsWireGuardSessionJournal` (phases 1 Prepared, 2 Applied, 3 Recovered, 4 Acknowledged).
- Network: `WindowsWireGuardNetworkJournal`.
- Stage: `WindowsStageProfileJournal`.
- Protection: `WindowsProtectionStateStore` over `WindowsProtectionStateFileIo`.

**Health**
- `WindowsTunnelHealthProbe` and `observeOwnerNativeHealthLocked`.
- Coordinator readiness in `tick`, with a 45 s window (`NormalUnreadyWindowMilliseconds`, `ProtectionState.h`).

**Engines**
- `WindowsWireGuardNtAdapter` (WireGuardNT)
- `WindowsAmneziaWireGuardRuntime` and `WindowsAgentManagedAwgRuntime`
- `WindowsXrayRealityRuntime`
- `WindowsHysteria2Runtime`
- `WindowsOpenVpnRuntime`

### Agent flows (Windows)

**Connect (3)**
1. Client `connectSessionImpl` → server `serveOne` → `handle`. The server checks trust, the deadline horizon and split/rule capability (op 760 reasons 100–118).
2. WPC admission:
   - authority reload;
   - op 771 admission flags;
   - cleanup debt refuses the request (reason 221);
   - `applyLocked(ConnectIntent)`, which persists and arms the block;
   - `dispatchLegacy`.
3. Inverse policy → `bindWindowsConnectionSplitPolicy` → `prepareRoutingRules` → WWGS `connect`. That step runs:
   1. the journals;
   2. `openCredentialEnvelope`;
   3. `sessionJournal_->prepare`;
   4. `adapter_->create`, which runs `networkPolicy_->prepare` and `commit`;
   5. `markApplied`;
   6. the watchdog.
4. The coordinator records `ObserveConnection`. Online is decided by `tick` and the health probe.
5. The ack phase calls `session->acknowledge`, then sends the receipt.

**PrepareStandby (15) / DropStandby (18)**
1. Pipe gates refuse the request when warm standby is disabled, when a live routing-rules projection is active, or when the manifest is superseded.
2. The coordinator refuses when there is a pending transition, a pause or safe mode.
3. Prepare runs in WWGS `prepareStandby`. Drop runs as `prepareDropForProtocol` → `dropReserveInstanceLocked` → `markDropApplied`.
4. The outcome is logged as `standby_transition`.
5. A profile refresh keeps a Ready reserve that repeats the same server and credentials: `reconcileProfileRefreshLocked` → `rebindReserveLocked` raises its manifest version in the WAL and in memory (reason 15). Any other reserve is superseded and prepared again.

**Owner Stop: ReleaseOwnedProtection (28) on the `-protection` lane**
1. `releaseOwnerFast` checks admission and generation, then runs the reducer `Release`.
2. It sets the `fastOwnerReleased_` fence and publishes the `PendingOwnerStop` tombstone.
3. It calls `claimIndependentRelease` and `interruptConnectionDns`, then waits up to 350 ms for negative publication.
4. `completeIndependentRelease` opens WFP (op 787 per step).
5. It wakes the timer and replies IdleOpen.
6. A later DisconnectSession (4) or ReleaseProtection (7) runs `completePendingOwnerReleaseLocked`.

**Cleanup-debt retry**
1. The timer thread calls `coordinator->tick()` every second or on wake.
2. `retryOwnerReleaseCleanupLocked` walks these steps and sets the first failing one as `OwnerReleaseDebt` (op 779):
   - binding authority → selectors → journal;
   - `stopAllAndProveClean` → DNS disarm (**debt kind 15**) → native reset;
   - foreign/owned guard → payload internet → receipt → final save (op 778).
3. Leaf failures emit op 782.
4. Backoff is 15 s (twice 1 s for NativeReset). After a Normal terminal it is 15 s, then 60 s.

**Startup**
1. `serviceWorker` starts with a 90 s budget (op 90 on expiry).
2. Bootstrap protection read. When the Normal window has expired it runs an independent BLOCK removal (op 92).
3. `runAuthenticatedStartupRecovery` recovers bypass routes (op 91), userspace runtimes and AWG.
4. `session->recover()`.
5. The protection store and runtime start, then the timer, then `initialize()`.
6. `SERVICE_RUNNING`, then the listener.
7. The startup restore runs `retryStartupConnectionRestore` (op 94).
8. Deferred debt retries back off 5 s, 15 s, 60 s.

**Service stop**
1. The SCM handler cancels connects.
2. `WindowsAgentOrderedShutdown` runs in order:
   - stop diagnostics;
   - join threads;
   - join lanes;
   - stop LAN;
   - `recordOrderlyServiceStop` and `stopForService`;
   - `wireGuardSession->recover()` unless a Strict guard is retained.

**Linux**
- `handleConnect` → decrypt → admit → `adapter->create` → `LinuxWireGuardRuntime::prepare`, which runs: journal Prepared → nft guard → interface → netlink → network apply → verify. Then a two-phase `commit`.
- Runtime phases: 1 Prepared … 7 Committed, 8 ProtectedIdle.
- The leak guard is nftables (`LinuxNftablesLeakGuardApi.cpp`), DNS uses systemd-resolved, and the journals are encrypted (`LinuxEncryptedJournal.cpp`).
- There is no protection reducer: command 24 returns CapabilityUnavailable.

### Diagnostics decoding

Event and field names are defined in `src/diagnostics/DiagnosticLog.h` (`enum class Event`, `enum class Field`) and `DiagnosticLog.cpp`. **Operation codes are numeric literals at each emit site, and the same number is reused across events, so always decode the pair (event, operation).** To find the emitter: `grep -rn "Field::Operation, <N>U" src agent`.

| Op | Event | Meaning |
|---|---|---|
| 0 / 1 / 2 | agent_command_result, protection_release | Execution result / durable ack / receipt (`recordCommandResult`) |
| 90 | runtime_failure | Startup 90 s deadline expired |
| 91 | runtime_failure | Bypass-route journal recovery failed |
| **92** | runtime_failure | Independent owned-BLOCK removal: the startup Normal window, or `emergencyReleaseOwnedPolicy` |
| 94 | runtime_failure / connect_phase | Automatic restore decision (`WindowsProtectionCoordinator.h` decision and failure bits) |
| 101–112, 125 | runtime_failure + `error` | IP Helper operation (`IpHelperDiagnosticOperation`): 102 GetIpInterface, 105 DeleteAddress, 107 CreateRoute, 108 DeleteRoute, 111/112 Read/WriteDns. `error` 1168 = ERROR_NOT_FOUND (idempotent) |
| 101–107 | runtime_failure + `guard_error` | WFP operation: 102 AddFilter, 105 DeleteSubLayer, 107 ForeignVpnCoexistence |
| 121 | cleanup_result / runtime_failure | Overloaded: Hy2 legacy firewall cleanup, inverse-DNS worker, entry probe, Xray log replay |
| 126 | agent_command_result | WFP tunnel-DNS protection replaced (`count` = filters) |
| **760** | agent_command_result | Split / routing admission. `native_substep`: 100–199 pipe, 200–299 coordinator, 300–399 durable service, 400–499 WFP, **500–513 `WindowsRoutingRulesStep`** (504 WfpReplacement, 512 Rollback). `agent_error` here is `LocalAgentError` (13 RoutingRulesApplyFailed, 14 RoutingRulesRollbackFailed). See `WindowsSplitPolicyDiagnostics.h` |
| 770 | connect_phase | User command admission (`ready` = debts clean) |
| 771 | connect_phase | Coordinator admission flags; `protection_state` = `ProtectionPhase` |
| 771–775 + DebtInventory | connect_phase | Measured debt proof (AWG, Hy2/Xray pools, userspace adapters, network journal) |
| 776 / 777 | connect_phase | Reset after owner release / WFP reset after interruption |
| 778 / 779 | connect_phase | Owner-release final durability / owner-release debt (`cleanup_debt_kind`) |
| 780 / 781 | connect_phase | Protection save / atomic file write |
| 782 | connect_phase | Owner cleanup leaf failure (kinds 101–113) |
| 785 | connect_phase (client) | Owner-release status observation |
| 786 | connect_phase | Pipe queue admission (0 admitted, 1 timeout, 2 cancelled) |
| 787 | connect_phase | Independent release steps |
| 801 | agent_request_span | Pipe actor capture / image hash cache |

**Agent enums**

| Enum | Values | Defined in |
|---|---|---|
| `ProtectionError` | 0 None, 1 Unavailable, 2 Unauthorized, 3 MachineBusy, 4 StaleGeneration, 5 IdempotencyConflict, 6 InvalidDuration, 7 StrictPauseUnavailable, 8 ClockUntrusted, 9 ProfileExpired, 10 CleanupRequired, 11 DurableWriteRequired, 12 NativeStageMismatch, 13 RecoveryRequired, 14 SafeModeActive, 15 CodecInvalid, 16 Overflow | `src/agent/ProtectionState.h` |
| `ProtectionPhase` (agent `protection_state`) | 1 IdleOpen, 2 ConnectingProtected, 3 OnlineProtected, 4 DisconnectedProtected, 5 PausePreparing, 6 PausedOpen, 7 ResumePreparing, 8 RecoveryProtected, 9 SafeModeProtected, 10 ReleasePreparing | `src/agent/ProtectionState.h` |
| `ProtectionMode` | 1 LegacyProtected, 2 Normal, 3 Strict, 4 NoBlocking | `src/agent/ProtectionState.h` |
| `LocalAgentSessionError` | 0 None, 1 RecoveryRequired, 2 RecoveryFailure, 3 ProfileUnavailable, 4 ProfileNotApplied, 5 SelectionMismatch, 6 CandidateUnavailable, 7 UnsupportedProtocol, 8 DecryptionFailure, 9 AdapterFailure, 10 CleanupFailure, 11 JournalFailure, 12 HealthUnavailable, 13 ConnectDeadlineExceeded, 14 ProfileNotYetValid, 15 ProfileExpired, 16 ClockUntrusted | `src/agent/LocalAgentContract.h` |
| `LocalAgentError` | 0 None, 1 Unavailable, 2 ProtocolVersionMismatch, 3 AuthenticationRequired, 4 InvalidRequest, 5 CapabilityUnavailable, 6 Rejected, 7 ProfileExpired, 8 ClockUntrusted, 9 ProfileNotYetValid, 10 SplitPolicyRecoveryRequired, 11 RoutingRuleNetworkUnsupported, 12 ApplicationSplitAmneziaWireGuardUnsupported, 13 RoutingRulesApplyFailed, 14 RoutingRulesRollbackFailed | `src/agent/LocalAgentContract.h` |
| `OwnerReleaseDebt` (op 779 `cleanup_debt_kind`) | 0 None, 1 BindingAuthority, 2 NewerAuthority, 3 IndependentSweep, 4 FastOpen, 5 SelectorOpen, 6 JournalAuthority, 7 StopAll, 8 NativeReset, 9 ForeignGuard, 10 OwnedGuard, 11 PayloadInternet, 12 MaintenanceIntent, 13 Receipt, 14 FinalDurability, 15 ConnectionDns | `WindowsProtectionCoordinator.h` |
| `LocalAgentStandbyState` (`standby_state`) | 0 Unavailable, 1 Empty, 2 Preparing, 3 Ready, 4 Promoting, 5 Dropping, 6 ProtectedTerminal | `LocalAgentContract.h` |
| `StandbyReason` (`standby_reason`) | 0 Completed, 1 Preparing, 2 Ready, 3 ProofAvailable, 4 ProofUnavailable, 5 Empty, 6 TransportFailure, 7 AdmissionFailure, 8 SessionFailure, 9 AdapterFailure, 10 MissingPayload, 11 NativeFailure, 12 ProfileSuperseded, 13 ActiveRebound, 14 ActiveRetained, 15 ReserveRebound | `DiagnosticLog.h` |

What `agent_error` means depends on the emitter:
- `recordCommandResult` with a session payload writes `LocalAgentSessionError`.
- Op 760 and the IPC `standby_transition` write `LocalAgentError`.
- `deadline_expired` writes a session error.

Other fields:
- `standby_error_code` = `domain << 16 | code`, where the domain is 1 Agent, 2 Session, 3 Adapter, 4 Protection, 5 Transport.
- `adapter_error` = `VpnAdapterError` (`src/agent/VpnAdapter.h`).
- `transport_error` = `WindowsNamedPipeClientError`.
- `span_phase` = `SpanPhase` (`src/diagnostics/DiagnosticSpan.h`).

**Agent diagnostics files**
- Location: `C:\ProgramData\DevourAgent\identity\diagnostics\`. The series are `diagnostic-current.jsonl`, `-1..3` and `diagnostic-decisions-current.jsonl`.
- Size: 32 MiB per trace file and 8 MiB per decision file. That is about 0.5 GB/day at idle, and it is always on.

## Build, packaging, tests

### Top-level layout

| Path | Contents | Owned / vendored |
|---|---|---|
| `CMakeLists.txt` | Monolithic build of about 9.2k lines: options, engine gates, every core/agent/test target, about 300 CTest registrations, CPack | owned |
| `CMakePresets.json`, `vcpkg.json` | Presets per platform; vcpkg manifest (asio, lz4, libssh2[openssl], nlohmann-json, openssl) | owned |
| `cmake/` | 31 modules: engine pins, signing trust, Linux deploy, mobile, CLI/TUI targets, test phases, vcpkg overlay | owned |
| `src/`, `agent/`, `app/`, `qml/`, `runtime/` | Product code (see the other sections) | owned |
| `cli/`, `tui/` | Opt-in `devour` console and FTXUI TUI | owned |
| `transport/client-api-udp/` | Go HTTP/3 (QUIC) helper for the Client API: about 15 own files plus `vendor/` | owned + vendored deps |
| `third_party/` | Xray-core v26.3.27, Hysteria app/v2.12.1, amneziawg-windows v3.0.2 (modified, RAWG0006), FTXUI tarball, geodata, `xray-core-w2` overlay | vendored / patched |
| `packaging/` | `windows/` (WiX, MSI guard DLL, setup stub, C# installer-native), `linux/` (deb scripts), `*-security/` Go overrides | owned |
| `linux/` | systemd units, D-Bus service/policy/introspection, polkit | owned |
| `android/`, `mobile/`, `apple/` | Android service and Go/C engine overlays; shared mobile glue (sing-box, OpenVPN3 bridges); Apple packet-tunnel extension | owned overlays |
| `contracts/` | Wire, journal and trust contracts, OpenAPI, JSON schemas | owned |
| `security/` | Release public pins, supply-chain pins | owned |
| `scripts/` | Engine build/fetch, MSI/Setup, `verify-*` drivers, `provision-agent.ps1` | owned |
| `tests/` | unit, qt, qml, cmake contracts, cli-a, android, live, helpers, scripts, fixtures | owned |
| `docs/` | ADR 0001–0022, `API.md` (Client API operator specification), `contracts/`, this map | owned |

### Version

`project(Devour VERSION x.y.z)` in `CMakeLists.txt` must equal `"version-semver"` in `vcpkg.json`; configure fails if they differ. The version flows into CPack, the `.rc.in` resources, `DEVOUR_CLI_VERSION` and `app/ApplicationVersion.h.in`.

### Presets

| Platform | Presets | Notes |
|---|---|---|
| Dev | `core`, `desktop` | Ninja Multi-Config, Debug, tests ON, `out/build/<preset>` |
| Windows | `desktop-windows-release` | Static Qt, `x64-windows-static` |
| | `desktop-windows-qmllint` | |
| | workflow `desktop-windows-verify` | |
| Linux | `desktop-linux-{x64,arm64}-release` | Also `-verify` variants and `linux-*-asan-ubsan` |
| macOS | `desktop-macos-{arm64,x64}-release` | |
| Android | `android-{arm64,x64}-release` | Build presets `-apk` and `-aab` |
| iOS | `ios-arm64-release` | Xcode, unsigned |

- Pinned presets expect `QT_ROOT` and `VCPKG_ROOT` in the environment.
- Configure fails unless the Qt version is exactly `DEVOUR_EXPECTED_QT_VERSION=6.11.0`.

### Key options

| Group | Options |
|---|---|
| Build shape | `DEVOUR_BUILD_GUI`, `DEVOUR_BUILD_TESTS` (desktop only), `DEVOUR_BUILD_CLIENT_CONSOLE` (cli/tui, off by default), `DEVOUR_ENABLE_DEMO_MODE` (links `devour_fake_agent`), `DEVOUR_REQUIRE_PRODUCTION_RUNTIME`, `DEVOUR_REPRODUCIBLE_RELEASE` |
| Agent pins | `DEVOUR_WINDOWS_AGENT_PIPE_NAME` (default `\\.\pipe\Devour.VpnAgent.v1`), `DEVOUR_WINDOWS_AGENT_EXPECTED_SID` (`S-1-5-18`), `..._EXPECTED_SHA256`, `..._SIGNER_CERTIFICATE_SHA256`, `DEVOUR_LINUX_AGENT_EXPECTED_SHA256` |
| Client API | `DEVOUR_CLIENT_API_TRANSPORT` (`https-tcp`, `http3-udp`), `DEVOUR_CLIENT_API_TLS_TRUST_MODE` (`ca`, `spki-sha256`, `leaf-sha256`) — `cmake/ClientApiUdpTransport.cmake` |
| Trust | `DEVOUR_MANIFEST_{,NEXT_}SIGNING_KEY_ID` / `_PUBLIC_KEY_HEX` (`cmake/ClientSigningTrust.cmake`), `cmake/UpdateReleaseTrust.cmake` |

### Engines

Engines are never taken from PATH or downloaded at configure time. Each one comes in as a binary-plus-manifest pair of cache variables. Configure checks the contract id, byte count, SHA-256, signer and license, and fails on any mismatch. Contract ids include RWGNT001, RAWG0007, RAWGL001, RHY20005, RXRY0005 and ROVPN001.

- **Pins:** `cmake/ProtocolEnginePins.cmake`. Versions: WireGuardNT 1.1, amneziawg-windows v3.0.2 plus a patch record, amneziawg-go, sing-box v1.13.12, Hysteria v2.12.1, Xray v26.3.27, OpenVPN v2.7.5.
- **Producers:**
  - `scripts/fetch-windows-{wireguardnt,openvpn}-engine.ps1`;
  - `scripts/prepare-windows-engine-security-deps.py` uses Python 3.9 or later and the pinned Windows Go 1.26.11 compiler to stage the reviewed Windows Go module upgrades under `out/windows-engine-security/source`. It verifies downloaded archives and source digests, and keeps the Linux source inputs in `third_party/` intact.
  - `scripts/build-windows-engines-from-source.ps1` builds the prepared Windows sources offline twice and checks the resulting SHA-256 and linked symbols. `-OwnerSingleBuild` produces a local diagnostic receipt for AmneziaWG or Hysteria2. Release packaging and provisioning require the reproducible build receipt.
  - Linux: `scripts/build-{xray,hysteria,linux-amneziawg}-engine.ps1`, `build-linux-l2-engines.sh`.
- **Mobile:**
  - `cmake/MobileTunnelBackendPins.cmake` and `cmake/MobileOpenVpn3.cmake`;
  - `cmake/AndroidCombinedGoEngines.cmake` pins one `libdevour-go-engines.so` (RBGO0001);
  - `cmake/AppleWireGuardExtension.cmake`.

### Windows packaging (ZIP → MSI → Setup)

1. **ZIP.** `cpack` (`CPACK_GENERATOR "ZIP"`) produces `Devour-<ver>-Windows-AMD64.zip`, driven by `scripts/verify-windows-desktop.ps1 -Package`.
2. **MSI.** `scripts/build-windows-msi.ps1` takes the audited ZIP hash and pinned WiX 4.0.4, then runs `cpack -G WIX`. It emits the `RBMSI001–007` proof lines.
   - Sources in `packaging/windows/`: `devour-wix-template.in`, `devour-root-guard.wxs`, `devour-desktop-shortcut.wxs`, `devour-installer-en-us.wxl`.
   - Custom actions: the `DevourMsiGuard` DLL and `DevourInstallerNative.dll` (C#).
   - The agent is installed by `scripts/provision-agent.ps1`, which runs as LocalSystem.
   - UpgradeCode: `3293EA6A-A489-504C-B448-46C35EB18FB8`. Per-machine, x64.
3. **Setup.exe.** `scripts/build-windows-setup.ps1` wraps the OpenVPN MSI and the Devour MSI. Note that it still hardcodes `$setupVersion = '0.4.5'`.

Release rounds (version bump, pinned predecessor, `verify-artifact-binding.py`, receipts) are driven by scripts that live outside this repo.

### Tests

- **Wiring.**
  - Tests are registered under `if(DEVOUR_BUILD_TESTS)` in the root `CMakeLists.txt`.
  - QML tests come in through `add_subdirectory(tests/qml)`.
  - Labels exist only for the CLI phase gates (`cli-a1`…`cli-a16`). Everything else is selected by name regex.
- **Layout.**
  - `tests/unit/`: one plain executable per file, using an `expect()` helper; there is no gtest. `FooBarTests.cpp` builds `devour_foo_bar_tests`, registered under the CTest name `foo-bar`, often with a `windows-`, `linux-` or `qt-` prefix.
  - `tests/qt/`: Qt-linked controller and runtime tests. Some accept `--case-filter`.
  - `tests/qml/`: `tst_*.qml`.
  - `tests/cmake/`: build, packaging and installer contracts.
  - `tests/live/`: built but deliberately not in CTest (Windows/Linux privileged acceptance probes).
- **QML groups** (`tests/qml/CMakeLists.txt`, offscreen and software backend):

  | Harness | Tests |
  |---|---|
  | `devour_qml_tests` | `qml-application-controller` (whole dir), `qml-home-main`, `qml-home-standby`, `qml-home-service-standby`, `qml-exit-failover`, `qml-key-pool`, `qml-access-key-*`, … |
  | `devour_qml_language_tests` (embeds the 7 `.qm`) | `qml-languages`, `qml-routing-rules`, `qml-xray-entry-options`, `qml-premium-routing`, `qml-update-notice`, `qml-local-network`, … |
  | `devour_qml_application_split_tests` (Windows) | `qml-application-split-draft`, `qml-inverse-split-draft` |
  | not QML | `application-languages` |

- **Fakes.**
  - `agent/common/FakeVpnAgent` and `FakeMultiTunnelAgent` (`devour_fake_agent`, also demo mode).
  - Fake named-pipe agent server: `tests/helpers/WindowsLocalAgentTestServer.cpp`.
  - WFP: `FakeWfpNativeApi : IWindowsWfpNativeApi` in `tests/unit/WindowsWireGuardWfpLeakGuardTests.cpp`.
  - Linux: fake bus and polkit transports.
  - Many per-test `FakeAgent : ILocalAgentClient`.
- **Translations.** `python tests/scripts/test_translations.py --lupdate <qt>/lupdate.exe --lrelease <qt>/lrelease.exe -v` is manual and not in CTest (`app/i18n/README.md`).
- **Single test examples.**

  ```text
  ctest --preset desktop-debug -R "^qml-routing-rules$"
  ctest --preset desktop-debug -R "^qml-"
  ctest --test-dir out/build/desktop -C Debug -R "^windows-wfp" --output-on-failure
  out/build/desktop/Debug/devour_qml_language_tests -input tests/qml/tst_RoutingRulesPage.qml   # QT_QPA_PLATFORM=offscreen
  ```

### Platforms

- **Linux.**
  - Agent `devour-vpn-agent`, built from `src/agent/linux/LinuxPrivilegedAgentMain.cpp`.
  - The systemd unit is `Type=dbus`, `BusName=app.devour.client.Agent1`. It runs as root with only `CAP_NET_ADMIN`.
  - D-Bus activation goes only through systemd. Methods: `Exchange`, `ConnectAdmission`, `RetryStartupRecovery`, `Acknowledge`.
  - There is a polkit policy, and a network-restore service (`devour-vpn-agent --restore-network-service`, `app.devour.client.NetworkRestore1`).
  - Packaging: CPack TGZ and DEB; `packaging/linux/deb/postinst` checks the agent SHA pin.
  - References: ADR 0019, ADR 0020, `contracts/linux-system-bus-agent-v1.md`.
- **Android.**
  - `android/AndroidManifest.xml` declares `DevourActivity`, `DevourVpnService` (always-on capable), `DevourProfileRenewalService` and `DevourDiagnosticProvider`.
  - Java lives in `android/src/app/devour/client/`.
  - One Go runtime, `libdevour-go-engines.so`, carries wireguard-go, amneziawg-go, sing-box and tunmux. OpenVPN3 comes in through JNI.
  - References: ADR 0013–0018, `scripts/android/README.md`.
- **Apple.** `apple/NetworkExtension/DevourPacketTunnelProvider.swift` plus engine Swift wrappers and Go overlays. The Xcode extension target is `devour_packet_tunnel_extension`.
- **Mobile glue.**
  - `mobile/sing-box-fork/devourmobile/` is a Go package exposing a C ABI with a protect callback.
  - `mobile/openvpn3-fork/` is the `rbov_*` C ABI.

### CLI / TUI

- **`devour-cli`** (shipped; `app/cli-launcher/`) has no Qt and no state. It maps commands onto the GUI binary's own command mode (`Devour --status`, `--connect`, `--activate -`). Commands: `status`, `connect`, `disconnect`, `exits`, `exit`, `protocols`, `activate`, `recover`, `diagnostics`, `version`. On Linux, `sudo devour-cli` acts for the invoking user.
- **`devour` console** (opt-in: `cli/`, `tui/`, `runtime/devour-clientd`) talks to `devour-clientd` over a per-user pipe with length-framed JSON. The peer is verified against install receipts. The command catalog is `src/control/CommandCatalog.cpp`. On Linux the daemon refuses to start ("A17").

### Contracts and ADRs

`contracts/` holds:
- local agent CBOR v1–v6 (v6 is current), egress proof, the Linux system bus;
- the profile manifest schemas and signing, the credential envelope, the stage journal;
- Client API OpenAPI and schemas;
- Windows WFP leak guard, network scope and WireGuard session/policy/journal contracts;
- failover state and lease contracts;
- WireGuard, Xray and ruleset contracts;
- LAN and self-hosted contracts.

| ADR | Topic |
|---|---|
| 0001 | Qt toolchain and licensing |
| 0002 | Signed manifest trust |
| 0003 | Manifest cache and rollback state |
| 0004 | Enrollment and session |
| 0005 | Windows privileged agent and pipe IPC |
| 0006 | HPKE credential envelope |
| 0007 | Stage-profile journal |
| 0008 | WireGuardNT backend |
| 0009 | Crash-safe control operations |
| 0010 | Native health gate |
| 0011 | Tunnel-bound DNS/HTTPS probe |
| 0012 | Signed connecting grace |
| 0013–0018 | Android and mobile |
| 0019, 0020 | Linux agent and runtime |
| 0021 | Manifest schema 2 validity |
| 0022 | Current and next signing pins |

## Task → where to look

| Task | Start at |
|---|---|
| Home shows the wrong state or text | `qml/pages/HomePage.qml` (`displayState`, `stateBadge`, `statusTitle`), then `ClientOrchestrator::connectionState()` |
| Stop / Quit misbehaves | `ClientOrchestrator::stop`, `performStop`, `serviceOwnerStopWork`; agent WPC `releaseOwnerFast`, `retryOwnerReleaseCleanupLocked`; `app/main.cpp` quit wiring |
| Unexpected reconnect or failover | `FailoverController::onHealthSample` (decision ladder), `tearDownActiveTunnel`, `finishTerminalFailure`, `ClientOrchestrator::attemptAllowed` |
| Warm reserve not ready | `ClientOrchestrator::queueStandbyWork`, `FailoverController::sustainStandbyPool`; agent WWGS `prepareStandby`, `reconcileStandbyWorkerLocked`; pipe gates in WNPA `handle` |
| Routing rules / DNS | `app/RoutingRulesController.cpp`, `app/SplitTunnelController.cpp::publishRoutingRules`; agent `WindowsWireGuardNetworkPolicy::applyRoutingRulesLocked`, `WindowsNativeDnsSupervisor`, `WindowsInverseDns*` |
| Leaks / kill switch | `effectiveProtectionMode` (`ProtectionState.cpp`), `WindowsProtectionRuntime::setBlockingEnabled`, `WindowsWireGuardWfpLeakGuard` |
| Agent will not start or recover | ASM `serviceWorker`, `runAuthenticatedStartupRecovery`, `recoverStartupDebt`; WPC `initializeLocked` |
| A new wire command | `LocalAgentWire.h` enum and codec, the `contracts/local-agent-cbor-v6.md` delta, WNPA `handle` / `handleLegacy` lane filters, `localAgentCommandHorizon` |
| A diagnostics number | the decoding tables above, then `grep -rn "Field::Operation, <N>U"` |
| Activation, profile, trust | `ClientLifecycleController::activate`, `ConfiguredClientLifecycleRuntime`, `src/profile/ManifestTrust.h` |
| Translations | `app/i18n/devour_*.ts` → lrelease → `.qm`; check with `tests/scripts/test_translations.py`; QML tests `qml-languages` and `application-languages` |
| Windows package | `scripts/verify-windows-desktop.ps1 -Package`, `scripts/build-windows-msi.ps1`, `packaging/windows/` |

## Search anchors

| Identifier | File |
|---|---|
| `enum class LocalAgentCommand`, `LocalAgentProtocolVersion` | `src/agent/LocalAgentWire.h`, `src/agent/LocalAgentContract.h` |
| `WindowsNamedPipeAgentServer::handle` / `handleLegacy` / `serveOne`, `WindowsNamedPipeAgentClient::call` | `src/agent/windows/WindowsNamedPipeAgent.cpp` |
| `releaseOwnerFast`, `retryOwnerReleaseCleanupLocked`, `recordOwnerReleaseDebtLocked`, `OwnerReleaseDebt` | `src/agent/windows/WindowsProtectionCoordinator.{h,cpp}` |
| `reduceProtection`, `effectiveProtectionMode` | `src/agent/ProtectionState.cpp` |
| `stopAllAndProveClean` | `src/agent/windows/WindowsProtectionRuntime.cpp` |
| `reconcileStandbyWorkerLocked`, `armConnectWatchdogLocked` | `src/agent/windows/WindowsWireGuardSession.cpp` |
| `armAndObserveGlobalGuard`, `removeOwnedBlocksForOwnerRelease` | `src/agent/windows/WindowsWireGuardWfpLeakGuard.cpp` |
| `applyRoutingRulesLocked`, `MaximumWindowsRoutingRuleHosts` | `src/agent/windows/WindowsWireGuardNetworkPolicy.{h,cpp}` |
| `WindowsRoutingRulesStep` | `src/agent/windows/WindowsSplitPolicyDiagnostics.h` |
| `runAuthenticatedStartupRecovery`, `measuredDebtProof`, `WindowsAgentOrderedShutdown` | `agent/windows/AgentServiceMain.cpp` |
| `DesktopOwnerStopExchangeBudget`, `serviceOwnerStopWork`, `internetReleaseProven`, `startBlockers`, `foreignVpnCarryingInternet`, `queueStandbyWork`, `installCoreHooks` | `src/client_runtime/ClientOrchestrator.cpp` |
| `enum class ConnectionState`, `AutomaticStopReason`, `recordSwitchDecision` | `src/failover/FailoverTypes.h`, `FailoverController.{h,cpp}` |
| `publishRoutingRules`, `pollJournal` | `app/SplitTunnelController.cpp`, `app/RoutingRulesController.cpp` |
| `tryAutoConnect`, `quitDevour` | `qml/App.qml`, `app/main.cpp` |
| `enum class Event`, `enum class Field`, `StandbyReason` | `src/diagnostics/DiagnosticLog.h` |
| `LinuxVpnAgentBackend::handleRequest`, `actionFor` | `src/agent/linux/` |
| `CPACK_GENERATOR`, `RBMSI00`, `DEVOUR_WIREGUARDNT_` | `CMakeLists.txt`, `scripts/build-windows-msi.ps1`, `cmake/ProtocolEnginePins.cmake` |
