#include "agent/apple/ApplePacketTunnelController.h"

#if defined(__APPLE__)

#include "agent/apple/ApplePacketTunnelHandoffStore.h"

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace devour::agent::apple_tunnel {
namespace {

constexpr std::size_t MaximumConfigurationValueSize = 255U;

[[nodiscard]] bool validConfigurationValue(
    const std::string_view value,
    const bool allowSpace) noexcept
{
    return !value.empty() &&
        value.size() <= MaximumConfigurationValueSize &&
        std::ranges::all_of(value, [allowSpace](const char character) {
            const auto byte = static_cast<unsigned char>(character);
            return byte >= (allowSpace ? 0x20U : 0x21U) &&
                byte <= 0x7eU;
        });
}

[[nodiscard]] NSString* makeString(const std::string_view value)
{
    return [[NSString alloc]
        initWithBytes:value.data()
        length:value.size()
        encoding:NSUTF8StringEncoding];
}

[[nodiscard]] ApplePacketTunnelState mapStatus(
    const NEVPNStatus status) noexcept
{
    switch (status) {
    case NEVPNStatusInvalid:
        return ApplePacketTunnelState::Invalid;
    case NEVPNStatusDisconnected:
        return ApplePacketTunnelState::Disconnected;
    case NEVPNStatusConnecting:
        return ApplePacketTunnelState::Connecting;
    case NEVPNStatusConnected:
        return ApplePacketTunnelState::Connected;
    case NEVPNStatusReasserting:
        return ApplePacketTunnelState::Reasserting;
    case NEVPNStatusDisconnecting:
        return ApplePacketTunnelState::Disconnecting;
    }
    return ApplePacketTunnelState::Invalid;
}

[[nodiscard]] ApplePacketTunnelControllerError mapHandoffError(
    const ApplePacketTunnelHandoffError error) noexcept
{
    switch (error) {
    case ApplePacketTunnelHandoffError::None:
        return ApplePacketTunnelControllerError::None;
    case ApplePacketTunnelHandoffError::InvalidRequest:
        return ApplePacketTunnelControllerError::InvalidRequest;
    case ApplePacketTunnelHandoffError::ProfileValidityRejected:
        return ApplePacketTunnelControllerError::ProfileValidityRejected;
    case ApplePacketTunnelHandoffError::Unavailable:
        return ApplePacketTunnelControllerError::Unavailable;
    case ApplePacketTunnelHandoffError::Conflict:
    case ApplePacketTunnelHandoffError::AccessDenied:
    case ApplePacketTunnelHandoffError::StorageFailure:
        return ApplePacketTunnelControllerError::HandoffFailure;
    }
    return ApplePacketTunnelControllerError::HandoffFailure;
}

} // namespace

class ApplePacketTunnelController::State final
    : public std::enable_shared_from_this<State> {
public:
    State(
        std::string providerBundleIdentifier,
        std::string localizedDescription,
        std::string handoffService,
        std::string keychainAccessGroup)
        : providerBundleIdentifier_(std::move(providerBundleIdentifier)),
          localizedDescription_(std::move(localizedDescription)),
          handoffStore_(
              std::move(handoffService),
              std::move(keychainAccessGroup))
    {
        if (!validConfigurationValue(providerBundleIdentifier_, false) ||
            !validConfigurationValue(localizedDescription_, true)) {
            throw std::invalid_argument(
                "invalid Apple packet-tunnel controller configuration");
        }
        snapshot_ = {
            .state = ApplePacketTunnelState::Disconnected,
            .error = ApplePacketTunnelControllerError::None,
        };
    }

    ~State()
    {
        id observer = nil;
        std::optional<std::string> pendingAttempt;
        {
            const std::lock_guard lock(mutex_);
            observer = statusObserver_;
            statusObserver_ = nil;
            pendingAttempt = std::move(pendingAttempt_);
        }
        if (observer != nil) {
            [[NSNotificationCenter defaultCenter] removeObserver:observer];
        }
        if (pendingAttempt.has_value()) {
            static_cast<void>(handoffStore_.remove(*pendingAttempt));
        }
    }

    [[nodiscard]] ApplePacketTunnelControllerError startPreparedOwned(
        profile::SecretBytes handoff) noexcept;
    [[nodiscard]] ApplePacketTunnelControllerError stop() noexcept;
    [[nodiscard]] ApplePacketTunnelSnapshot snapshot() const noexcept;

private:
    void beginPreferenceStart(
        std::uint64_t generation,
        std::string activationAttemptId);
    void managerLoaded(
        std::uint64_t generation,
        const std::string& activationAttemptId,
        NSArray<NETunnelProviderManager*>* managers,
        NSError* error);
    void preferencesSaved(
        std::uint64_t generation,
        const std::string& activationAttemptId,
        NETunnelProviderManager* manager,
        NSError* error);
    void preferencesReloaded(
        std::uint64_t generation,
        const std::string& activationAttemptId,
        NETunnelProviderManager* manager,
        NSError* error);
    void observe(NETunnelProviderManager* manager);
    [[nodiscard]] bool stillStarting(
        std::uint64_t generation,
        std::string_view activationAttemptId) const noexcept;
    void failStart(
        std::uint64_t generation,
        std::string activationAttemptId,
        ApplePacketTunnelControllerError error) noexcept;

    mutable std::mutex mutex_;
    std::string providerBundleIdentifier_;
    std::string localizedDescription_;
    ApplePacketTunnelHandoffStore handoffStore_;
    NETunnelProviderManager* __strong manager_{nil};
    id __strong statusObserver_{nil};
    std::optional<std::string> pendingAttempt_;
    std::uint64_t generation_{0U};
    ApplePacketTunnelSnapshot snapshot_;
};

ApplePacketTunnelControllerError
ApplePacketTunnelController::State::startPreparedOwned(
    profile::SecretBytes handoff) noexcept
{
    std::optional<std::string> stagedAttempt;
    try {
        std::uint64_t generation = 0U;
        {
            const std::lock_guard lock(mutex_);
            if (snapshot_.operationPending ||
                snapshot_.state == ApplePacketTunnelState::Connected ||
                snapshot_.state == ApplePacketTunnelState::Connecting ||
                snapshot_.state == ApplePacketTunnelState::Reasserting ||
                snapshot_.state ==
                    ApplePacketTunnelState::Disconnecting) {
                return ApplePacketTunnelControllerError::Busy;
            }
            ++generation_;
            generation = generation_;
            snapshot_ = {
                .state = ApplePacketTunnelState::Connecting,
                .error = ApplePacketTunnelControllerError::None,
                .operationPending = true,
            };
        }

        auto staged = handoffStore_.stageOwned(std::move(handoff));
        if (!staged.staged()) {
            const auto error = mapHandoffError(staged.error);
            const std::lock_guard lock(mutex_);
            if (generation_ == generation) {
                snapshot_ = {
                    .state = ApplePacketTunnelState::Disconnected,
                    .error = error,
                    .operationPending = false,
                };
            }
            return error;
        }

        const std::string activationAttemptId =
            std::move(*staged.activationAttemptId);
        stagedAttempt = activationAttemptId;
        {
            const std::lock_guard lock(mutex_);
            if (generation_ != generation ||
                !snapshot_.operationPending) {
                static_cast<void>(
                    handoffStore_.remove(activationAttemptId));
                return ApplePacketTunnelControllerError::Busy;
            }
            pendingAttempt_ = activationAttemptId;
        }
        beginPreferenceStart(generation, activationAttemptId);
        stagedAttempt.reset();
        return ApplePacketTunnelControllerError::None;
    } catch (...) {
        if (stagedAttempt.has_value()) {
            static_cast<void>(handoffStore_.remove(*stagedAttempt));
        }
        const std::lock_guard lock(mutex_);
        snapshot_ = {
            .state = ApplePacketTunnelState::Disconnected,
            .error = ApplePacketTunnelControllerError::StartFailure,
            .operationPending = false,
        };
        if (!stagedAttempt.has_value() ||
            pendingAttempt_ == stagedAttempt) {
            pendingAttempt_.reset();
        }
        return ApplePacketTunnelControllerError::StartFailure;
    }
}

ApplePacketTunnelControllerError
ApplePacketTunnelController::State::stop() noexcept
{
    try {
        NETunnelProviderManager* manager = nil;
        std::optional<std::string> pendingAttempt;
        {
            const std::lock_guard lock(mutex_);
            ++generation_;
            pendingAttempt = std::move(pendingAttempt_);
            manager = manager_;
            snapshot_.operationPending = false;
            snapshot_.error = ApplePacketTunnelControllerError::None;
            snapshot_.state = manager == nil
                ? ApplePacketTunnelState::Disconnected
                : ApplePacketTunnelState::Disconnecting;
        }
        if (pendingAttempt.has_value()) {
            const auto removed = handoffStore_.remove(*pendingAttempt);
            if (removed != ApplePacketTunnelHandoffError::None) {
                const std::lock_guard lock(mutex_);
                snapshot_.error =
                    ApplePacketTunnelControllerError::HandoffFailure;
                return snapshot_.error;
            }
        }
        if (manager != nil) {
            [manager.connection stopVPNTunnel];
        }
        return ApplePacketTunnelControllerError::None;
    } catch (...) {
        const std::lock_guard lock(mutex_);
        snapshot_.error = ApplePacketTunnelControllerError::StopFailure;
        return snapshot_.error;
    }
}

ApplePacketTunnelSnapshot
ApplePacketTunnelController::State::snapshot() const noexcept
{
    const std::lock_guard lock(mutex_);
    return snapshot_;
}

bool ApplePacketTunnelController::State::stillStarting(
    const std::uint64_t generation,
    const std::string_view activationAttemptId) const noexcept
{
    const std::lock_guard lock(mutex_);
    return generation_ == generation && snapshot_.operationPending &&
        pendingAttempt_ ==
            std::optional<std::string>{activationAttemptId};
}

void ApplePacketTunnelController::State::beginPreferenceStart(
    const std::uint64_t generation,
    std::string activationAttemptId)
{
    auto state = shared_from_this();
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!state->stillStarting(generation, activationAttemptId)) {
            static_cast<void>(
                state->handoffStore_.remove(activationAttemptId));
            return;
        }
        [NETunnelProviderManager
            loadAllFromPreferencesWithCompletionHandler:^(
                NSArray<NETunnelProviderManager*>* managers,
                NSError* error) {
                state->managerLoaded(
                    generation,
                    activationAttemptId,
                    managers,
                    error);
            }];
    });
}

void ApplePacketTunnelController::State::managerLoaded(
    const std::uint64_t generation,
    const std::string& activationAttemptId,
    NSArray<NETunnelProviderManager*>* managers,
    NSError* error)
{
    if (!stillStarting(generation, activationAttemptId)) {
        static_cast<void>(handoffStore_.remove(activationAttemptId));
        return;
    }
    if (error != nil || managers == nil) {
        failStart(
            generation,
            activationAttemptId,
            ApplePacketTunnelControllerError::PreferencesFailure);
        return;
    }

    NSString* providerIdentifier =
        makeString(providerBundleIdentifier_);
    NETunnelProviderManager* selected = nil;
    for (NETunnelProviderManager* candidate in managers) {
        NEVPNProtocol* protocol = candidate.protocolConfiguration;
        if (![protocol isKindOfClass:[NETunnelProviderProtocol class]]) {
            continue;
        }
        NETunnelProviderProtocol* tunnelProtocol =
            (NETunnelProviderProtocol*)protocol;
        if (![tunnelProtocol.providerBundleIdentifier
                isEqualToString:providerIdentifier]) {
            continue;
        }
        if (selected != nil) {
            failStart(
                generation,
                activationAttemptId,
                ApplePacketTunnelControllerError::PreferencesFailure);
            return;
        }
        selected = candidate;
    }
    if (selected == nil) {
        selected = [[NETunnelProviderManager alloc] init];
    }

    NETunnelProviderProtocol* protocol =
        [[NETunnelProviderProtocol alloc] init];
    protocol.providerBundleIdentifier = providerIdentifier;
    protocol.serverAddress = makeString(localizedDescription_);
    protocol.providerConfiguration = @{
        @"contractVersion": @"RBWA0001"
    };
    selected.protocolConfiguration = protocol;
    selected.localizedDescription = makeString(localizedDescription_);
    selected.enabled = YES;

    auto state = shared_from_this();
    [selected saveToPreferencesWithCompletionHandler:^(NSError* saveError) {
        state->preferencesSaved(
            generation,
            activationAttemptId,
            selected,
            saveError);
    }];
}

void ApplePacketTunnelController::State::preferencesSaved(
    const std::uint64_t generation,
    const std::string& activationAttemptId,
    NETunnelProviderManager* manager,
    NSError* error)
{
    if (!stillStarting(generation, activationAttemptId)) {
        static_cast<void>(handoffStore_.remove(activationAttemptId));
        return;
    }
    if (error != nil || manager == nil) {
        failStart(
            generation,
            activationAttemptId,
            ApplePacketTunnelControllerError::PreferencesFailure);
        return;
    }
    auto state = shared_from_this();
    [manager loadFromPreferencesWithCompletionHandler:^(NSError* loadError) {
        state->preferencesReloaded(
            generation,
            activationAttemptId,
            manager,
            loadError);
    }];
}

void ApplePacketTunnelController::State::preferencesReloaded(
    const std::uint64_t generation,
    const std::string& activationAttemptId,
    NETunnelProviderManager* manager,
    NSError* error)
{
    if (!stillStarting(generation, activationAttemptId)) {
        static_cast<void>(handoffStore_.remove(activationAttemptId));
        return;
    }
    if (error != nil || manager == nil || !manager.enabled ||
        ![manager.protocolConfiguration
            isKindOfClass:[NETunnelProviderProtocol class]]) {
        failStart(
            generation,
            activationAttemptId,
            ApplePacketTunnelControllerError::PreferencesFailure);
        return;
    }

    NETunnelProviderSession* session =
        (NETunnelProviderSession*)manager.connection;
    NSError* startError = nil;
    const BOOL accepted = [session startTunnelWithOptions:@{
        @"activationAttemptId": makeString(activationAttemptId)
    } andReturnError:&startError];
    if (!accepted || startError != nil) {
        failStart(
            generation,
            activationAttemptId,
            ApplePacketTunnelControllerError::StartFailure);
        return;
    }

    {
        const std::lock_guard lock(mutex_);
        if (generation_ != generation ||
            pendingAttempt_ !=
                std::optional<std::string>{activationAttemptId}) {
            [session stopVPNTunnel];
            static_cast<void>(
                handoffStore_.remove(activationAttemptId));
            return;
        }
        manager_ = manager;
        pendingAttempt_.reset();
        snapshot_ = {
            .state = ApplePacketTunnelState::Connecting,
            .error = ApplePacketTunnelControllerError::None,
            .operationPending = false,
        };
    }
    observe(manager);
}

void ApplePacketTunnelController::State::observe(
    NETunnelProviderManager* manager)
{
    id oldObserver = nil;
    {
        const std::lock_guard lock(mutex_);
        oldObserver = statusObserver_;
        statusObserver_ = nil;
    }
    if (oldObserver != nil) {
        [[NSNotificationCenter defaultCenter] removeObserver:oldObserver];
    }

    const std::weak_ptr<State> weakState = shared_from_this();
    id observer = [[NSNotificationCenter defaultCenter]
        addObserverForName:NEVPNStatusDidChangeNotification
        object:manager.connection
        queue:nil
        usingBlock:^(NSNotification*) {
            const auto state = weakState.lock();
            if (!state) {
                return;
            }
            const auto observed = mapStatus(manager.connection.status);
            const std::lock_guard lock(state->mutex_);
            if (state->manager_ == manager) {
                state->snapshot_.state = observed;
                state->snapshot_.operationPending = false;
                if (observed == ApplePacketTunnelState::Invalid) {
                    state->snapshot_.error =
                        ApplePacketTunnelControllerError::StartFailure;
                }
            }
        }];
    const std::lock_guard lock(mutex_);
    if (manager_ == manager) {
        statusObserver_ = observer;
    } else {
        [[NSNotificationCenter defaultCenter] removeObserver:observer];
    }
}

void ApplePacketTunnelController::State::failStart(
    const std::uint64_t generation,
    std::string activationAttemptId,
    ApplePacketTunnelControllerError error) noexcept
{
    const auto removal = handoffStore_.remove(activationAttemptId);
    if (removal != ApplePacketTunnelHandoffError::None) {
        error = ApplePacketTunnelControllerError::HandoffFailure;
    }
    const std::lock_guard lock(mutex_);
    if (generation_ == generation) {
        pendingAttempt_.reset();
        snapshot_ = {
            .state = ApplePacketTunnelState::Disconnected,
            .error = error,
            .operationPending = false,
        };
    }
}

ApplePacketTunnelController::ApplePacketTunnelController(
    std::string providerBundleIdentifier,
    std::string localizedDescription,
    std::string handoffService,
    std::string keychainAccessGroup)
    : state_(std::make_shared<State>(
          std::move(providerBundleIdentifier),
          std::move(localizedDescription),
          std::move(handoffService),
          std::move(keychainAccessGroup)))
{
}

ApplePacketTunnelController::~ApplePacketTunnelController() = default;

ApplePacketTunnelControllerError
ApplePacketTunnelController::startPreparedOwned(
    profile::SecretBytes handoff) noexcept
{
    return state_->startPreparedOwned(std::move(handoff));
}

ApplePacketTunnelControllerError ApplePacketTunnelController::stop() noexcept
{
    return state_->stop();
}

ApplePacketTunnelSnapshot ApplePacketTunnelController::snapshot() const noexcept
{
    return state_->snapshot();
}

} // namespace devour::agent::apple_tunnel

#endif
