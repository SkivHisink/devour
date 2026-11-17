// Included inside DiagnosticCommandLineTests.cpp's anonymous namespace after
// ProductionPipeCatalogRuntime and the external-Stop network fixture.
#ifdef _WIN32
void externalAdministrativeCleanupRevokesPriorAuthority(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreFormat {
        QSettings::Format value;
        ~RestoreFormat() { QSettings::setDefaultFormat(value); }
    } restore{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    unsigned rows = 0U;
    for (const bool retireOwner : {false, true}) {
        for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
            const auto label = std::string(retireOwner ? "external_uninstall_" : "external_administrative_") +
                std::to_string(static_cast<unsigned>(mode));
            QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
                directory + "/external-administrative-" + QString::number(rows));
            reconnect_pipe_test::Service service(mode);
            auto network = std::make_shared<ExternalStopFixture>();
            // The real bridge's health deadline is deterministic: every event
            // below occurs at t=1s, strictly before its existing ten-second
            // grace. Ending intent therefore requires revocation, not timeout.
            const auto healthBase = std::chrono::steady_clock::now();
            std::atomic<int> healthSeconds{0};
            int bootstraps = 0;
            ApplicationController gui([&] {
                return std::make_unique<ProductionPipeCatalogRuntime>(bootstraps, service);
            }, [&](LocalAgentVpnProfileBinding profile) {
                return std::make_unique<reconnect_pipe_test::Bridge>(std::move(profile), service,
                    [&] { return healthBase + std::chrono::seconds(healthSeconds.load()); });
            }, externalStopPersistence(network));
            gui.setForeignVpnSourceForTesting([] { return QString{}; });
            gui.setSessionControlClientFactory([&] { return service.client(); });
            gui.setWindowVisible(true);
            gui.startClientLifecycle();
            waitSplitCondition([&] {
                return gui.canStart() && !gui.clientLifecycleBusy() && !gui.serviceSessionDiscoveryPending();
            }, "administrative regression GUI did not finish its real pipe bootstrap", 6000);
            expect(gui.setManagedProtocolPin("wireguard"), "administrative regression refused WireGuard");
            gui.start();
            waitSplitCondition([&] { return gui.online(); },
                "administrative regression did not establish the owner-bound session", 6000);
            gui.pollHealthForTesting();
            expect(service.control->healthySamples > 0U && service.control->missingHealthSamples == 0U &&
                gui.connectionRequestedForTesting(),
                "administrative regression had no fresh native health before the external operation");
            auto observer = service.client();
            const auto originalSelection = observer->sessionStatus().selection;
            const auto originalRecord = service.control->coordinator.snapshot().record;
            expect(originalSelection && !isZeroDigest(originalRecord.owner.principalDigest) &&
                !isZeroDigest(originalRecord.owner.logonDigest) && originalRecord.owner.authorizationEpoch != 0U,
                "administrative regression did not bind the authenticated existing owner");
            std::optional<Generation> oldAuthority;
            {
                const std::lock_guard lock(service.control->mutex);
                expect(service.control->connectAuthorities.size() == 1U,
                    "administrative regression sent an unexpected initial Connect");
                oldAuthority = service.control->connectAuthorities.front();
            }
            expect(oldAuthority.has_value(), "administrative regression Start had no captured authority");
            const auto attemptsBefore = service.control->connectAttempts.load();
            const auto acceptedBefore = service.control->connects.load();
            const auto disconnectsBefore = service.control->legacyDisconnectCalls.load();
            const auto releasesBefore = service.control->legacyReleaseCalls.load();
            const auto typedStopsBefore = service.control->explicitOwnerReleases.load();
            const auto statusesBefore = service.control->successfulProtectionStatuses.load();
            std::atomic<bool> restarted{false};
            std::atomic<unsigned> healthFailuresAtRestart{0U};
            {
                const std::lock_guard lock(service.control->mutex);
                service.control->beforeNextProtectionStatus = [&] {
                    healthFailuresAtRestart = service.control->missingHealthSamples.load();
                    // Executed inside the authenticated status request, after
                    // the old coordinator's request-generation capture and
                    // before its reply. No unavailable reply is injected.
                    service.control->externalAdministrativeCleanupAndRestart(retireOwner);
                    restarted.store(true, std::memory_order_release);
                };
            }
            gui.refreshProtectionStatus();
            waitSplitCondition([&] {
                return restarted.load(std::memory_order_acquire) && !agentCallInFlight() &&
                    service.control->successfulProtectionStatuses > statusesBefore;
            }, "successful ProtectionStatus did not cross the external cleanup/coordinator restart", 6000);
            ProtectionSnapshot crossedStatus;
            {
                const std::lock_guard lock(service.control->mutex);
                expect(service.control->lastSuccessfulProtectionStatus.has_value(),
                    "external cleanup had no successful authenticated status reply");
                crossedStatus = *service.control->lastSuccessfulProtectionStatus;
            }
            expect(healthFailuresAtRestart == 0U && crossedStatus.available &&
                crossedStatus.error == ProtectionError::None && crossedStatus.phase == ProtectionPhase::IdleOpen &&
                crossedStatus.observed == ProtectionObservation::Open &&
                crossedStatus.generation.machineSessionId == oldAuthority->machineSessionId &&
                crossedStatus.generation.value > oldAuthority->value,
                "administrative regression missed successful same-machine IdleOpen status before failed health");
            const auto cleanedRecord = service.control->coordinator.snapshot().record;
            expect(!cleanedRecord.resumeSelection && !retainsReconnectProtection(cleanedRecord) &&
                !service.control->native.connected && !service.control->native.requested,
                "external lifecycle helper did not durably complete real administrative cleanup");
            expect(retireOwner ? isZeroDigest(cleanedRecord.owner.principalDigest)
                : cleanedRecord.owner == originalRecord.owner,
                "external administrative/uninstall helper used the wrong owner-retirement semantics");

            healthSeconds = 1;
            network->networkScopeMarker = 'b';
            network->networkChanged = true;
            gui.processNetworkChangeForTesting();
            waitSplitCondition([&] {
                return !agentCallInFlight() && (!gui.connectionRequestedForTesting() ||
                    service.control->connectAttempts > attemptsBefore);
            }, "network-scope administrative regression did not settle before the health deadline", 6000);
            const auto automaticAttempts = service.control->connectAttempts.load() - attemptsBefore;
            const auto automaticAccepted = service.control->connects.load() - acceptedBefore;
            std::cout << "[OBSERVE] " << label << " clock=1s statusAcrossRestart=success"
                << " oldIntent=" << gui.connectionRequestedForTesting()
                << " automaticConnectAttempts=" << automaticAttempts
                << " automaticConnectAccepted=" << automaticAccepted
                << " ownerStop=" << crossedStatus.lastOwnerStop.has_value() << '\n';
            expect(!gui.connectionRequestedForTesting() && !gui.online() && !gui.busy() && automaticAttempts == 0U,
                "external administrative cleanup retained old GUI intent or sent a new automatic Connect before health timeout");
            expect(crossedStatus.lastOwnerStop &&
                crossedStatus.lastOwnerStop->machineSessionId == oldAuthority->machineSessionId &&
                crossedStatus.lastOwnerStop->value > oldAuthority->value &&
                lastExplicitOwnerStopGeneration(cleanedRecord) == crossedStatus.lastOwnerStop,
                "external administrative revocation was not durable and visible across coordinator restart");
            // Repeat the changed-scope and health callbacks after retirement:
            // no queued automatic request may escape the revocation fence.
            for (unsigned event = 0U; event != 3U; ++event) {
                network->networkChanged = true;
                gui.processNetworkChangeForTesting();
                gui.pollHealthForTesting();
            }
            expect(service.control->connectAttempts == attemptsBefore &&
                service.control->legacyDisconnectCalls == disconnectsBefore &&
                service.control->legacyReleaseCalls == releasesBefore &&
                service.control->explicitOwnerReleases == typedStopsBefore,
                "old GUI mutated the externally cleaned session during read-only reconciliation");
            const auto beforeAdmission = service.control->connectAttempts.load();
            const auto rejected = observer->connectSession(*originalSelection,
                "round8-old-administrative-authority-" + label, {}, oldAuthority);
            expect(!rejected.succeeded() && rejected.adapterErrorCode == "protection_stale_generation" &&
                service.control->connectAttempts > beforeAdmission &&
                service.control->connects == acceptedBefore && !service.control->native.connected &&
                !service.control->native.requested,
                "real coordinator admitted the Connect authority revoked by external administrative cleanup");
            const auto afterAdmission = observer->protectionStatus();
            expect(afterAdmission.lastOwnerStop == crossedStatus.lastOwnerStop &&
                service.control->coordinator.snapshot().record.owner == cleanedRecord.owner,
                "rejected stale Connect changed the durable revocation or reattached a retired owner");
            expect(!service.transportFailures,
                "external administrative regression recorded an authenticated pipe transport failure");
            gui.shutdownForTesting();
            std::cout << "[PASS] " << label
                << " successfulStatusAcrossRestart=1 networkAt=1s automaticConnectAttempts=0"
                << " oldAuthorityRejected=1 ownerRetired=" << retireOwner << '\n';
            ++rows;
        }
    }
    expect(rows == 6U, "external administrative/uninstall revocation matrix omitted a protection mode");
}
#endif
