#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumUniqueSenderBytes = 255U;
constexpr auto FenceRecord = "owner-release-fence-v1";
constexpr auto FenceBinding = "devour-linux-owner-release-fence-v1";
constexpr std::ptrdiff_t MaximumPendingPerUid = 4;

void clearWireBytes(LocalAgentWireBytes& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
}

[[nodiscard]] std::optional<LocalAgentPayloadDigest> frameDigest(
    const LocalAgentWireBytes& frame) noexcept
{
    if (frame.empty() || frame.size() > MaximumAgentRequestBytes) {
        return std::nullopt;
    }
    LocalAgentPayloadDigest digest{};
    unsigned int digestLength = 0U;
    if (EVP_Digest(
            frame.data(),
            frame.size(),
            digest.data(),
            &digestLength,
            EVP_sha256(),
            nullptr) != 1 ||
        digestLength != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

[[nodiscard]] bool equalDigest(
    const LocalAgentPayloadDigest& left,
    const LocalAgentPayloadDigest& right) noexcept
{
    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

[[nodiscard]] std::int64_t systemUnixMilliseconds()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] bool hasCanonicalOperationKey(const std::string_view key,
    const std::string_view prefix)
{
    return key.starts_with(prefix) &&
        isCanonicalRequestId(std::string(key.substr(prefix.size())));
}

[[nodiscard]] bool isOrdinaryDisconnect(const LocalAgentWireRequest& request)
{
    const std::string_view key = request.context.idempotencyKey;
    return request.command == LocalAgentCommand::DisconnectSession &&
        (hasCanonicalOperationKey(key, LinuxDisconnectKeyPrefix) ||
         hasCanonicalOperationKey(key, LinuxExplicitRecoveryDisconnectKeyPrefix) ||
         hasCanonicalOperationKey(key, LinuxHeldDisconnectKeyPrefix));
}

[[nodiscard]] bool isOwnerRelease(const LocalAgentWireRequest& request)
{
    return request.command == LocalAgentCommand::DisconnectSession &&
        request.context.idempotencyKey.starts_with(LinuxOwnerDisconnectKeyPrefix);
}

[[nodiscard]] bool hasOwnerReleaseNonce(const LocalAgentRequestContext& context)
{
    const auto key = std::string_view(context.idempotencyKey).substr(LinuxOwnerDisconnectKeyPrefix.size());
    if (!key.starts_with(context.requestId)) return false;
    const auto suffix = key.substr(context.requestId.size());
    return suffix.empty() || (suffix.size() == 1U + LinuxAdmissionNonceBytes &&
        suffix.front() == ':' && std::ranges::all_of(suffix.substr(1U), [](const char digit) {
            return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
        }));
}

[[nodiscard]] LinuxPrivilegedAgentServiceReply completedRelease(const std::string& nonce)
{
    return {.frame = encodeLocalAgentResponse({.requestId = nonce, .session = LocalAgentSessionResult{}})};
}

[[nodiscard]] LocalAgentWireBytes encodeReleaseStatus(const std::string& requestId, const LocalAgentSessionResult& status)
{
    if (status.state == LocalAgentConnectionState::CleanupRequired && !status.selection &&
        status.sessionError == LocalAgentSessionError::RecoveryRequired)
        return encodeLocalAgentResponse({.requestId = requestId, .health = LocalAgentHealthResult{
            .sessionError = status.sessionError, .adapterErrorCode = status.adapterErrorCode}});
    return encodeLocalAgentResponse({.requestId = requestId, .session = status});
}

[[nodiscard]] std::optional<std::string_view> takeLine(std::string_view& record)
{
    const auto delimiter = record.find('\n');
    if (delimiter == std::string_view::npos) return std::nullopt;
    const auto line = record.substr(0, delimiter);
    record.remove_prefix(delimiter + 1U);
    return line;
}

[[nodiscard]] std::optional<LinuxAgentClock::time_point> takeReleaseExpiry(std::string_view& record)
{
    const auto line = takeLine(record);
    if (!line) return std::nullopt;
    std::chrono::milliseconds::rep ticks{};
    const auto parsed = std::from_chars(line->data(), line->data() + line->size(), ticks);
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(LinuxAgentClock::now().time_since_epoch());
    const std::chrono::milliseconds expires(ticks);
    if (parsed.ec != std::errc{} || parsed.ptr != line->data() + line->size() || expires > now + LinuxOwnerReleaseBudget)
        return std::nullopt;
    if (expires <= now) return LinuxAgentClock::time_point::min();
    return LinuxAgentClock::time_point(expires);
}

[[nodiscard]] bool decodeReleaseState(std::string_view record, const std::string_view busId,
    LinuxPrivilegedAgentServiceConfiguration& configuration)
{
    const auto storedBusId = takeLine(record);
    if (!storedBusId || storedBusId->size() != busId.size()) return false;
    if (*storedBusId != busId) return true;
    if (record.empty()) return false;
    // The prior format starts directly with the unique sender and holds only
    // an active fence. The new format prefixes an active-fence indicator.
    const bool legacy = record.front() == ':';
    const bool hasFence = legacy || record.front() == '1';
    if (!legacy) {
        if (!hasFence && record.front() != '0') return false;
        record.remove_prefix(1U);
    }
    if (hasFence) {
        const auto sender = takeLine(record);
        const auto expires = takeReleaseExpiry(record);
        LinuxAgentReleaseFence fence;
        if (!sender || !isCanonicalLinuxUniqueSender(*sender) || !expires ||
            record.size() < fence.owner.nonce.size()) return false;
        fence.owner.sender = *sender;
        const auto* nonce = reinterpret_cast<const std::uint8_t*>(record.data());
        std::copy_n(nonce, fence.owner.nonce.size(), fence.owner.nonce.begin());
        record.remove_prefix(fence.owner.nonce.size());
        fence.expires = *expires;
        if (*expires > LinuxAgentClock::now()) configuration.restoredFence = std::move(fence);
    }
    if (legacy) return record.empty();
    while (!record.empty()) {
        const auto sender = takeLine(record);
        const auto nonce = takeLine(record);
        const auto expires = takeReleaseExpiry(record);
        if (!sender || !isCanonicalLinuxUniqueSender(*sender) || !nonce || !isCanonicalRequestId(std::string(*nonce)) || !expires)
            return false;
        if (*expires > LinuxAgentClock::now())
            configuration.restoredReceipts.emplace(std::pair{std::string(*sender), std::string(*nonce)}, *expires);
    }
    return true;
}

[[nodiscard]] std::string releaseExpiryTicks(const LinuxAgentClock::time_point expires)
{
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(expires.time_since_epoch()).count());
}

void pruneCompletedReleases(LinuxCompletedReleaseReceipts& receipts)
{
    const auto now = LinuxAgentClock::now();
    std::erase_if(receipts, [now](const auto& entry) { return entry.second <= now; });
}

[[nodiscard]] LinuxAgentAuthorizationAction actionFor(
    const LocalAgentCommand command) noexcept
{
    switch (command) {
    case LocalAgentCommand::Capabilities:
        return LinuxAgentAuthorizationAction::None;
    case LocalAgentCommand::EncryptionIdentity:
    case LocalAgentCommand::StageProfile:
        return LinuxAgentAuthorizationAction::StageProfile;
    case LocalAgentCommand::ConnectSession:
    case LocalAgentCommand::SessionStatus:
    case LocalAgentCommand::SessionHealth:
    case LocalAgentCommand::EgressHealth:
    case LocalAgentCommand::GetTunnelRoute:
    case LocalAgentCommand::ConnectOpenVpnLan:
    case LocalAgentCommand::OpenVpnLanStatus:
    case LocalAgentCommand::TrafficJournal:
    case LocalAgentCommand::SetDiagnosticsLogging:
        return LinuxAgentAuthorizationAction::Connect;
    case LocalAgentCommand::DisconnectSession:
    case LocalAgentCommand::ReleaseProtection:
    case LocalAgentCommand::DisconnectOpenVpnLan:
    case LocalAgentCommand::ReleaseOpenVpnLanProtection:
        return LinuxAgentAuthorizationAction::Disconnect;
    }
    return LinuxAgentAuthorizationAction::Connect;
}

[[nodiscard]] LocalAgentError authorizationError(
    const LinuxAgentAuthorizationResult result) noexcept
{
    switch (result) {
    case LinuxAgentAuthorizationResult::Authorized:
        return LocalAgentError::None;
    case LinuxAgentAuthorizationResult::AuthenticationRequired:
        return LocalAgentError::AuthenticationRequired;
    case LinuxAgentAuthorizationResult::Denied:
        return LocalAgentError::Rejected;
    case LinuxAgentAuthorizationResult::Unavailable:
        return LocalAgentError::Unavailable;
    }
    return LocalAgentError::Unavailable;
}

} // namespace

std::string linuxAdmissionNonce(const LinuxSessionReleaseOwner& owner)
{
    constexpr std::string_view hex = "0123456789abcdef";
    std::string nonce;
    nonce.reserve(LinuxAdmissionNonceBytes);
    for (const auto byte : owner.nonce) {
        nonce.push_back(hex[byte >> 4U]);
        nonce.push_back(hex[byte & 15U]);
    }
    return nonce;
}

bool configureLinuxOwnerReleaseFenceStore(LinuxPrivilegedAgentServiceConfiguration& configuration,
    std::shared_ptr<ILinuxSealedRecordStore> store, std::shared_ptr<const profile::SecretBytes> key, std::string busId)
{
    if (!store || !key || key->size() != LinuxJournalKeyBytes || busId.size() != 32U ||
        !std::ranges::all_of(busId, [](const char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) return false;

    const auto loaded = store->load(FenceRecord);
    if (loaded.error != LinuxSealedRecordStoreError::NotFound) {
        if (!loaded.loaded()) return false;
        const auto opened = openLinuxJournalRecord(*key, FenceBinding, loaded.record);
        if (!opened.opened()) return false;
        const auto bytes = opened.plaintext->bytes();
        if (!decodeReleaseState({reinterpret_cast<const char*>(bytes.data()), bytes.size()}, busId, configuration))
            return false;
    }

    configuration.saveReleaseState = [store, key, busId = std::move(busId)](
        const std::optional<LinuxAgentReleaseFence>& fence, const LinuxCompletedReleaseReceipts& receipts) {
        auto header = busId + '\n' + (fence ? '1' : '0');
        if (fence) header += fence->owner.sender + '\n' + releaseExpiryTicks(fence->expires) + '\n';
        std::vector<std::uint8_t> payload(header.begin(), header.end());
        if (fence) payload.insert(payload.end(), fence->owner.nonce.begin(), fence->owner.nonce.end());
        for (const auto& [identity, expires] : receipts) {
            const auto entry = identity.first + '\n' + identity.second + '\n' + releaseExpiryTicks(expires) + '\n';
            payload.insert(payload.end(), entry.begin(), entry.end());
        }
        const auto sealed = sealLinuxJournalRecord(*key, FenceBinding, profile::SecretBytes(std::move(payload)));
        return sealed.sealed() && store->save(FenceRecord, sealed.record) == LinuxSealedRecordStoreError::None;
    };
    return true;
}

LocalAgentWireResponse ILinuxPrivilegedAgentBackend::connect(
    const std::string& sender, LocalAgentWireRequest request, const AdmitConnect&)
{
    return handle(sender, std::move(request));
}

LocalAgentSessionResult ILinuxPrivilegedAgentBackend::releaseOwnerResources(bool)
{
    return {.error = LocalAgentError::CapabilityUnavailable};
}

LocalAgentSessionResult ILinuxPrivilegedAgentBackend::releaseUnownedProtection()
{
    return releaseOwnerResources(false);
}

bool LinuxPrivilegedAgentCall::busy() const noexcept
{
    return state_.load() != State::Finished;
}

bool LinuxPrivilegedAgentCall::finish() noexcept
{
    auto running = State::Running;
    return state_.compare_exchange_strong(running, State::Finished);
}

bool LinuxPrivilegedAgentCall::retireIfRunning() noexcept
{
    auto running = State::Running;
    return state_.compare_exchange_strong(running, State::Retiring);
}

bool isCanonicalLinuxUniqueSender(
    const std::string_view value) noexcept
{
    return value.size() >= 3U &&
        value.size() <= MaximumUniqueSenderBytes &&
        value.front() == ':' &&
        std::ranges::all_of(
            value.substr(1U),
            [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= 'A' && character <= 'Z') ||
                    (character >= '0' && character <= '9') ||
                    character == '_' || character == '-' ||
                    character == '.';
            });
}

LinuxPrivilegedAgentService::LinuxPrivilegedAgentService(
    LinuxPrivilegedAgentServiceConfiguration configuration,
    std::shared_ptr<ILinuxAgentAuthorizer> authorizer,
    std::shared_ptr<ILinuxPrivilegedAgentBackend> backend)
    : configuration_(std::move(configuration))
    , authorizer_(std::move(authorizer))
    , backend_(std::move(backend))
{
    if (configuration_.maximumDeadlineHorizon <=
            std::chrono::milliseconds::zero() ||
        configuration_.maximumDeadlineHorizon >
            LinuxAgentMaximumDeadlineHorizon ||
        configuration_.maximumPendingCallers == 0U ||
        configuration_.maximumPendingCallers > 64U ||
        authorizer_ == nullptr || backend_ == nullptr) {
        throw std::invalid_argument(
            "invalid Linux privileged-agent service configuration");
    }
    if (!configuration_.nowUnixMilliseconds) {
        configuration_.nowUnixMilliseconds = systemUnixMilliseconds;
    }
    releaseFence_ = configuration_.restoredFence;
    completedReleases_ = std::move(configuration_.restoredReceipts);
    backend_->setConnectRetired([this] { clearConnectOwner(); });
}

LinuxPrivilegedAgentService::~LinuxPrivilegedAgentService()
{
    backend_->setConnectRetired({});
    std::scoped_lock lock(mutex_);
    for (auto& [sender, pending] : pending_) {
        backend_->abandon(sender, pending.requestId);
        clearWireBytes(pending.responseFrame);
    }
}

LinuxPrivilegedAgentService::SenderPresence LinuxPrivilegedAgentService::watchSender(const std::string& sender)
{
    std::scoped_lock lock(senderMutex_);
    std::erase_if(watchedSenders_, [](const auto& entry) { return entry.second.expired(); });
    auto& watched = watchedSenders_[sender];
    auto departed = watched.lock();
    if (!departed) watched = departed = std::make_shared<std::atomic_bool>(false);
    return departed;
}

bool LinuxPrivilegedAgentService::markSenderDisconnected(const std::string& sender)
{
    std::scoped_lock lock(senderMutex_);
    const auto watched = watchedSenders_.find(sender);
    if (watched == watchedSenders_.end()) return false;
    const auto departed = watched->second.lock();
    return departed && !departed->exchange(true);
}

bool LinuxPrivilegedAgentService::admitConnect(const SenderIdentity& sender, const std::string& requestId)
{
    LinuxSessionReleaseOwner owner{.sender = sender.name};
    if (RAND_bytes(owner.nonce.data(), static_cast<int>(owner.nonce.size())) != 1) return false;
    std::scoped_lock lock(ownerMutex_);
    if (releaseFence_ || sender.departed->load()) return false;
    owner_ = std::move(owner);
    protectionOwner_ = sender;
    ownerConnectRequest_ = requestId;
    return true;
}

LinuxAgentAuthorizationAction LinuxPrivilegedAgentService::ownerAction(
    const LocalAgentCommand command, const SenderIdentity& sender)
{
    if (command == LocalAgentCommand::TrafficJournal || command == LocalAgentCommand::DisconnectSession ||
        command == LocalAgentCommand::ReleaseProtection) {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->owner.sender != sender.name)
            return LinuxAgentAuthorizationAction::ManageOtherOwner;
        if (protectionOwner_ && protectionOwner_->name != sender.name &&
            (protectionOwner_->uid != sender.uid || !protectionOwner_->departed->load()))
            return LinuxAgentAuthorizationAction::ManageOtherOwner;
    }
    return actionFor(command);
}

void LinuxPrivilegedAgentService::adoptDepartedOwner(const SenderIdentity& sender)
{
    std::scoped_lock lock(ownerMutex_);
    if (!releaseFence_ && protectionOwner_ && protectionOwner_->uid == sender.uid &&
        protectionOwner_->name != sender.name && protectionOwner_->departed->load()) {
        protectionOwner_ = sender;
        if (owner_) owner_->sender = sender.name;
        ownerConnectRequest_.clear();
    }
}

void LinuxPrivilegedAgentService::clearConnectOwner()
{
    std::scoped_lock lock(ownerMutex_);
    owner_.reset();
    ownerConnectRequest_.clear();
}

std::string LinuxPrivilegedAgentService::connectAdmission(const std::string& sender, const std::string& requestId)
{
    const std::unique_lock lock(ownerMutex_, std::try_to_lock);
    if (lock.owns_lock() && owner_ && owner_->sender == sender && ownerConnectRequest_ == requestId)
        return linuxAdmissionNonce(*owner_);
    return {};
}

bool LinuxPrivilegedAgentService::matchesReleaseAdmission(const std::optional<LinuxSessionReleaseOwner>& owner,
    const std::string& sender, const LocalAgentRequestContext& context) const
{
    const auto suffix = std::string_view(context.idempotencyKey).substr(
        LinuxOwnerDisconnectKeyPrefix.size() + context.requestId.size());
    return owner ? owner->sender == sender && !suffix.empty() && suffix.substr(1U) == linuxAdmissionNonce(*owner)
                 : suffix.empty();
}

bool LinuxPrivilegedAgentService::freshRelease(const LocalAgentRequestContext& context,
    const std::chrono::milliseconds remaining) const
{
    const auto now = configuration_.nowUnixMilliseconds();
    const auto deadline = context.deadlineUnixMilliseconds;
    return now >= 0 && deadline > now && deadline - now > remaining.count() &&
        deadline - now <= LinuxOwnerReleaseRequestLifetime.count();
}

bool LinuxPrivilegedAgentService::openReleaseFence(const LinuxSessionReleaseOwner& owner)
{
    // Serialize with admission and retain the same fence across retries.
    const auto now = LinuxAgentClock::now();
    if (releaseFence_ && releaseFence_->expires > now) return releaseFence_->owner == owner;
    const LinuxAgentReleaseFence fence{owner, now + LinuxOwnerReleaseBudget};
    if (configuration_.saveReleaseState && !configuration_.saveReleaseState(fence, completedReleaseReceipts()))
        return false;
    releaseFence_ = fence;
    return true;
}

bool LinuxPrivilegedAgentService::retireForOwnerRelease(const std::string& uniqueSender,
    LocalAgentWireBytes frame, LinuxPrivilegedAgentCall& call)
{
    if (frame.size() > LinuxOwnerReleaseMaximumFrameBytes ||
        !isCanonicalLinuxUniqueSender(uniqueSender) || !call.busy()) {
        clearWireBytes(frame);
        return false;
    }
    {
        std::scoped_lock lock(ownerMutex_);
        if (!owner_ || owner_->sender != uniqueSender) {
            clearWireBytes(frame);
            return false;
        }
    }
    const auto decoded = decodeLocalAgentRequest(frame);
    clearWireBytes(frame);
    if (!decoded.decoded() || !isOwnerRelease(*decoded.value) ||
        !hasOwnerReleaseNonce(decoded.value->context)) {
        return false;
    }
    std::optional<LinuxSessionReleaseOwner> captured;
    {
        std::scoped_lock lock(ownerMutex_);
        if (!owner_ || !matchesReleaseAdmission(owner_, uniqueSender, decoded.value->context)) return false;
        captured = owner_;
    }
    if (hasCompletedRelease(uniqueSender, decoded.value->context.requestId) ||
        !freshRelease(decoded.value->context, LinuxOwnerHandlerGrace) ||
        authorizer_->authorize(uniqueSender, LinuxAgentAuthorizationAction::Disconnect, false) !=
            LinuxAgentAuthorizationResult::Authorized ||
        !freshRelease(decoded.value->context, LinuxOwnerHandlerGrace)) return false;

    // Give a healthy handler a chance to finish. A stale retry cannot target
    // a newer operation because the caller captured this exact call at ingress.
    const auto start = LinuxAgentClock::now();
    const auto now = configuration_.nowUnixMilliseconds();
    const auto unixDeadline = decoded.value->context.deadlineUnixMilliseconds;
    if (now < 0 || unixDeadline <= now) return false;
    const auto remaining = std::chrono::milliseconds(unixDeadline - now);
    if (remaining <= LinuxOwnerHandlerGrace || remaining > LinuxOwnerReleaseRequestLifetime) return false;
    const auto expires = start + remaining;
    const auto deadline = start + LinuxOwnerHandlerGrace;
    while (call.busy() && LinuxAgentClock::now() < deadline) {
        std::this_thread::sleep_until((std::min)(deadline,
            LinuxAgentClock::now() + LinuxOwnerLossPoll));
    }
    std::scoped_lock lock(ownerMutex_);
    if (!call.busy() || owner_ != captured || LinuxAgentClock::now() >= expires || !freshRelease(decoded.value->context) ||
        hasCompletedRelease(uniqueSender, decoded.value->context.requestId) ||
        !openReleaseFence(*captured)) return false;
    // Persistence can outlast a request or the captured worker. Leave the
    // owner fence in place, but only restart for a still-fresh captured call.
    return LinuxAgentClock::now() < expires && freshRelease(decoded.value->context) && call.retireIfRunning();
}

bool LinuxPrivilegedAgentService::authorizeStartupRecoveryRetry(const std::string& sender, LocalAgentWireBytes frame)
{
    if (!isCanonicalLinuxUniqueSender(sender) || frame.size() > LinuxOwnerReleaseMaximumFrameBytes) {
        clearWireBytes(frame);
        return false;
    }
    const auto decoded = decodeLocalAgentRequest(frame);
    clearWireBytes(frame);
    if (!decoded.decoded() ||
        decoded.value->command != LocalAgentCommand::DisconnectSession || !freshRelease(decoded.value->context))
        return false;
    const auto& context = decoded.value->context;
    auto action = LinuxAgentAuthorizationAction::Disconnect;
    if (isOwnerRelease(*decoded.value)) {
        std::scoped_lock lock(ownerMutex_);
        if (!hasOwnerReleaseNonce(context) || !releaseFence_ || releaseFence_->expires <= LinuxAgentClock::now() ||
            !matchesReleaseAdmission(releaseFence_->owner, sender, context) ||
            hasCompletedRelease(sender, context.requestId)) return false;
    } else if (!hasCanonicalOperationKey(context.idempotencyKey, LinuxExplicitRecoveryDisconnectKeyPrefix)) {
        return false;
    } else {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->owner.sender != sender) action = LinuxAgentAuthorizationAction::ManageOtherOwner;
    }
    return authorizer_->authorize(sender, action, false) ==
        LinuxAgentAuthorizationResult::Authorized && freshRelease(context);
}

LinuxPrivilegedAgentServiceReply LinuxPrivilegedAgentService::startupRecoveryStatus(
    const std::string& sender, LocalAgentWireBytes frame, const LinuxStartupRecoveryPhase phase,
    const bool previousFailure) const
{
    if (!isCanonicalLinuxUniqueSender(sender) || frame.size() > LinuxOwnerReleaseMaximumFrameBytes) {
        clearWireBytes(frame);
        return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }
    const auto decoded = decodeLocalAgentRequest(frame);
    clearWireBytes(frame);
    if (!decoded.decoded())
        return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    const auto now = configuration_.nowUnixMilliseconds();
    const auto& context = decoded.value->context;
    if (now < 0 || context.deadlineUnixMilliseconds <= now ||
        context.deadlineUnixMilliseconds - now > configuration_.maximumDeadlineHorizon.count())
        return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
    // A replacement carries the predecessor's notice for observers while it
    // has no settled result of its own. Mutations still see its actual phase.
    const bool failed = phase == LinuxStartupRecoveryPhase::Failed ||
        (previousFailure && phase == LinuxStartupRecoveryPhase::Pending &&
            decoded.value->command == LocalAgentCommand::SessionStatus);
    if (!failed && decoded.value->command != LocalAgentCommand::SessionStatus &&
        decoded.value->command != LocalAgentCommand::ProtectionStatus && !isOwnerRelease(*decoded.value) &&
        !(decoded.value->command == LocalAgentCommand::DisconnectSession &&
          hasCanonicalOperationKey(context.idempotencyKey, LinuxExplicitRecoveryDisconnectKeyPrefix)))
        return {.error = LinuxPrivilegedAgentServiceError::Conflict};
    // This stateless refusal carries no profile or session identity and
    // requires no acknowledgement. The health envelope represents a typed
    // failure without a selection or a native health snapshot.
    return {.frame = encodeLocalAgentResponse({.requestId = context.requestId,
        .health = LocalAgentHealthResult{.sessionError = failed
                ? LocalAgentSessionError::RecoveryFailure : LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = std::string(failed ? LinuxStartupRecoveryFailedCode : LinuxStartupRecoveryPendingCode)}})};
}

bool LinuxPrivilegedAgentService::hasCompletedRelease(const std::string& sender, const std::string& nonce)
{
    std::scoped_lock lock(receiptMutex_);
    pruneCompletedReleases(completedReleases_);
    return completedReleases_.contains({sender, nonce});
}

LinuxCompletedReleaseReceipts LinuxPrivilegedAgentService::completedReleaseReceipts()
{
    std::scoped_lock lock(receiptMutex_);
    pruneCompletedReleases(completedReleases_);
    return completedReleases_;
}

std::optional<LinuxPrivilegedAgentServiceReply> LinuxPrivilegedAgentService::replayOwnerRelease(
    const std::string& uniqueSender, LocalAgentWireBytes frame, const bool acknowledgement)
{
    if (frame.size() > LinuxOwnerReleaseMaximumFrameBytes || !isCanonicalLinuxUniqueSender(uniqueSender)) {
        clearWireBytes(frame);
        return std::nullopt;
    }
    {
        std::scoped_lock lock(receiptMutex_);
        const auto first = completedReleases_.lower_bound({uniqueSender, {}});
        if (first == completedReleases_.end() || first->first.first != uniqueSender) {
            clearWireBytes(frame);
            return std::nullopt;
        }
    }
    if (acknowledgement) {
        const auto decoded = decodeResponseAcknowledgement(frame);
        clearWireBytes(frame);
        if (decoded.decoded() && hasCompletedRelease(uniqueSender, *decoded.value))
            return completedRelease(*decoded.value);
        return std::nullopt;
    }
    const auto decoded = decodeLocalAgentRequest(frame);
    clearWireBytes(frame);
    if (decoded.decoded() && isOwnerRelease(*decoded.value) &&
        hasOwnerReleaseNonce(decoded.value->context) && freshRelease(decoded.value->context) &&
        hasCompletedRelease(uniqueSender, decoded.value->context.requestId)) {
        return completedRelease(decoded.value->context.requestId);
    }
    return std::nullopt;
}

LinuxPrivilegedAgentServiceReply LinuxPrivilegedAgentService::exchangeOwnerRelease(
    const SenderIdentity& caller, const LocalAgentRequestContext& context)
{
    const auto& sender = caller.name;
    if (!freshRelease(context)) return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
    if (hasCompletedRelease(sender, context.requestId)) return completedRelease(context.requestId);
    {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->expires <= LinuxAgentClock::now())
            return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
        const auto admission = releaseFence_ ? std::optional{releaseFence_->owner} : owner_;
        if (!matchesReleaseAdmission(admission, sender, context))
            return {.error = LinuxPrivilegedAgentServiceError::AuthorizationFailure};
    }
    const auto action = ownerAction(LocalAgentCommand::DisconnectSession, caller);
    if (authorizer_->authorize(sender, action, false) !=
        LinuxAgentAuthorizationResult::Authorized) return {.error = LinuxPrivilegedAgentServiceError::AuthorizationFailure};
    if (caller.departed->load()) return {.error = LinuxPrivilegedAgentServiceError::InvalidSender};
    if (!freshRelease(context)) return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};

    bool fenced = false;
    {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->expires <= LinuxAgentClock::now())
            return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
        const auto admission = releaseFence_ ? std::optional{releaseFence_->owner} : owner_;
        if (!matchesReleaseAdmission(admission, sender, context))
            return {.error = LinuxPrivilegedAgentServiceError::AuthorizationFailure};
        if (owner_ && !openReleaseFence(*owner_))
            return {.error = LinuxPrivilegedAgentServiceError::BackendFailure};
        fenced = releaseFence_.has_value();
    }
    // A release before Connect admission can only request an idle snapshot.
    // Once admitted, this backend owns one profile slot, including any staged
    // replay or prepared Connect. Remove every outstanding ACK for that slot.
    const bool begin = fenced && !releaseStarted_;
    if (begin) {
        for (auto& entry : pending_) clearWireBytes(entry.second.responseFrame);
        pending_.clear();
    }
    const auto status = fenced ? backend_->releaseOwnerResources(begin) : backend_->releaseUnownedProtection();
    releaseStarted_ = fenced;
    releaseRequest_ = context;
    releaseSender_ = sender;
    releaseDeparted_ = caller.departed;
    releaseAction_ = action;
    return {.frame = encodeReleaseStatus(context.requestId, status)};
}

LinuxPrivilegedAgentServiceReply LinuxPrivilegedAgentService::acknowledgeOwnerRelease(
    const std::string& sender, const std::string& requestId)
{
    if (!releaseRequest_ || releaseRequest_->requestId != requestId || releaseSender_ != sender ||
        !releaseDeparted_ || releaseDeparted_->load())
        return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
    if (!freshRelease(*releaseRequest_)) return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
    if (authorizer_->authorize(sender, releaseAction_, false) !=
        LinuxAgentAuthorizationResult::Authorized) return {.error = LinuxPrivilegedAgentServiceError::AuthorizationFailure};
    if (!freshRelease(*releaseRequest_)) return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};

    // Serialize the ACK-time observation with all mutations. The client uses
    // this response as its snapshot, so it never trusts pre-ACK state.
    bool fenced = false;
    {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->expires <= LinuxAgentClock::now())
            return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
        const auto admission = releaseFence_ ? std::optional{releaseFence_->owner} : owner_;
        if (!matchesReleaseAdmission(admission, sender, *releaseRequest_))
            return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
        fenced = releaseFence_.has_value();
    }
    const auto status = fenced ? backend_->releaseOwnerResources(false) : backend_->releaseUnownedProtection();
    auto receipt = encodeReleaseStatus(requestId, status);
    if (receipt.empty() || !freshRelease(*releaseRequest_))
        return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
    if (status.succeeded() && status.state == LocalAgentConnectionState::Disconnected &&
        status.adapterErrorCode.empty() && !status.selection) {
        std::scoped_lock lock(ownerMutex_);
        if (releaseFence_ && releaseFence_->expires <= LinuxAgentClock::now())
            return {.error = LinuxPrivilegedAgentServiceError::DeadlineRejected};
        const auto admission = releaseFence_ ? std::optional{releaseFence_->owner} : owner_;
        if (!matchesReleaseAdmission(admission, sender, *releaseRequest_))
            return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
        if (releaseFence_) {
            auto receipts = completedReleaseReceipts();
            receipts.emplace(std::pair{sender, requestId}, LinuxAgentClock::now() + LinuxOwnerReleaseBudget);
            // One sealed write removes the fence and commits proof. A lost
            // reply or an ensuing daemon replacement can replay that proof.
            if (configuration_.saveReleaseState && !configuration_.saveReleaseState(std::nullopt, receipts))
                return {.error = LinuxPrivilegedAgentServiceError::BackendFailure};
            std::scoped_lock receiptLock(receiptMutex_);
            completedReleases_.swap(receipts);
        }
        owner_.reset();
        protectionOwner_.reset();
        ownerConnectRequest_.clear();
        releaseFence_.reset();
        releaseStarted_ = false;
    }
    releaseRequest_.reset();
    releaseDeparted_.reset();
    return {.frame = std::move(receipt)};
}

LinuxPrivilegedAgentServiceReply
LinuxPrivilegedAgentService::exchange(
    std::string uniqueSender,
    LocalAgentWireBytes frame)
{
    if (!isCanonicalLinuxUniqueSender(uniqueSender)) {
        clearWireBytes(frame);
        return {
            .error =
                LinuxPrivilegedAgentServiceError::InvalidSender};
    }
    if (frame.empty() || frame.size() > MaximumAgentRequestBytes) {
        clearWireBytes(frame);
        return {
            .error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }
    const auto departed = watchSender(uniqueSender);
    const auto uid = authorizer_->senderUid(uniqueSender);
    if (!uid || departed->load()) {
        clearWireBytes(frame);
        return {.error = LinuxPrivilegedAgentServiceError::InvalidSender};
    }
    const SenderIdentity caller{uniqueSender, *uid, departed};
    auto decoded = decodeLocalAgentRequest(frame, true);
    if (!decoded.decoded()) {
        clearWireBytes(frame);
        return {
            .error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }
    const auto digest = decoded.value->command == LocalAgentCommand::Capabilities
        ? std::optional<LocalAgentPayloadDigest>{LocalAgentPayloadDigest{}}
        : frameDigest(frame);
    clearWireBytes(frame);
    if (!digest) return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};

    std::scoped_lock lock(mutex_);
    if (departed->load()) return {.error = LinuxPrivilegedAgentServiceError::InvalidSender};
    std::int64_t now = -1;
    try {
        now = configuration_.nowUnixMilliseconds();
    } catch (...) {
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    const std::int64_t horizon =
        configuration_.maximumDeadlineHorizon.count();
    if (now < 0 || horizon <= 0 ||
        decoded.value->context.deadlineUnixMilliseconds <= now ||
        decoded.value->context.deadlineUnixMilliseconds - now >
            horizon) {
        return {
            .error =
                LinuxPrivilegedAgentServiceError::DeadlineRejected};
    }

    const std::string requestId = decoded.value->context.requestId;
    const std::int64_t deadline =
        decoded.value->context.deadlineUnixMilliseconds;
    const auto command = decoded.value->command;
    if (isOwnerRelease(*decoded.value)) {
        if (!hasOwnerReleaseNonce(decoded.value->context))
            return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};
        return exchangeOwnerRelease(caller, decoded.value->context);
    }
    bool allowedUnderReleaseFence = false;
    {
        std::scoped_lock ownerLock(ownerMutex_);
        if (releaseFence_) {
            if (releaseFence_->expires > LinuxAgentClock::now()) {
                // After successful native recovery the fence protects the
                // lost owner ACK. Authorized ordinary recovery Stop and
                // idle reads can proceed without allowing a new admission.
                allowedUnderReleaseFence = !owner_ && (command == LocalAgentCommand::SessionStatus ||
                    command == LocalAgentCommand::ProtectionStatus || command == LocalAgentCommand::ReleaseProtection ||
                    (command == LocalAgentCommand::DisconnectSession &&
                     hasCanonicalOperationKey(decoded.value->context.idempotencyKey, LinuxExplicitRecoveryDisconnectKeyPrefix)));
                if (!allowedUnderReleaseFence) return {.error = LinuxPrivilegedAgentServiceError::Conflict};
            } else {
                releaseFence_.reset();
                releaseStarted_ = false;
                releaseRequest_.reset();
                releaseDeparted_.reset();
            }
        }
    }
    pruneExpired(now);
    const LinuxAgentAuthorizationAction action = ownerAction(command, caller);
    LocalAgentWireResponse response{.requestId = requestId};
    // The log switch leaves the caller's own pending operation alone.
    const bool stateless = command == LocalAgentCommand::Capabilities ||
        command == LocalAgentCommand::SetDiagnosticsLogging;
    const auto existing = stateless ? pending_.end() : pending_.find(uniqueSender);
    const bool ordinaryStop = isOrdinaryDisconnect(*decoded.value);
    bool superseding = false;
    if (existing != pending_.end()) {
        const bool replay = equalDigest(existing->second.requestDigest, *digest) &&
            existing->second.requestId == requestId;
        if (replay && command != LocalAgentCommand::GetTunnelRoute &&
            command != LocalAgentCommand::TrafficJournal) {
            return {.frame = existing->second.responseFrame};
        }
        superseding = !replay && ordinaryStop;
        if (!replay && !superseding) {
            return {.error = LinuxPrivilegedAgentServiceError::Conflict};
        }
    }
    bool backendInvoked = false;
    if (action != LinuxAgentAuthorizationAction::None) {
        try {
            const LinuxAgentAuthorizationResult authorization =
                authorizer_->authorize(uniqueSender, action, false);
            response.error = authorizationError(authorization);
        } catch (...) {
            response.error = LocalAgentError::Unavailable;
        }
    }
    if (superseding && response.error != LocalAgentError::None) {
        // Keep the original operation if Disconnect authorization failed.
        return {.error = LinuxPrivilegedAgentServiceError::AuthorizationFailure};
    }
    if (departed->load()) return {.error = LinuxPrivilegedAgentServiceError::InvalidSender};
    bool ownerStop = false;
    if (ordinaryStop && response.error == LocalAgentError::None) {
        std::scoped_lock ownerLock(ownerMutex_);
        ownerStop = protectionOwner_.has_value();
    }
    if (!stateless && !ownerStop && response.error == LocalAgentError::None && existing == pending_.end() &&
        (pending_.size() >= configuration_.maximumPendingCallers ||
         std::ranges::count_if(pending_, [&caller](const auto& entry) { return entry.second.sender.uid == caller.uid; }) >=
             MaximumPendingPerUid))
        return {.error = LinuxPrivilegedAgentServiceError::CapacityExceeded};
    if (ownerStop) {
        // Old ACKs, including an independently prepared Stage, cannot prevent
        // the owner from stopping or revive prepared work after teardown.
        for (auto& [sender, operation] : pending_) {
            backend_->abandon(sender, operation.requestId);
            clearWireBytes(operation.responseFrame);
        }
        pending_.clear();
    } else if (existing != pending_.end()) {
        // An authorized Stop for this sender may retire its unacknowledged
        // Connect (including native cleanup) or recover a lost teardown reply.
        if (superseding)
            backend_->abandon(uniqueSender, existing->second.requestId);
        if (decoded.value->trafficJournalQuery)
            decoded.value->trafficJournalQuery->setEnabled.reset();
        clearWireBytes(existing->second.responseFrame);
        pending_.erase(existing);
    }
    if (response.error == LocalAgentError::None) {
        if (command == LocalAgentCommand::DisconnectSession || command == LocalAgentCommand::ReleaseProtection ||
            command == LocalAgentCommand::TrafficJournal)
            adoptDepartedOwner(caller);
        try {
            response = command == LocalAgentCommand::ConnectSession
                ? backend_->connect(uniqueSender, std::move(*decoded.value), [&]() -> std::optional<std::uint32_t> {
                    return admitConnect(caller, requestId) ? uid : std::nullopt;
                })
                : backend_->handle(uniqueSender, std::move(*decoded.value));
            backendInvoked = true;
        } catch (...) {
            backend_->abandon(uniqueSender, requestId);
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
        if (response.requestId != requestId) {
            backend_->abandon(uniqueSender, requestId);
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
        if (departed->load()) {
            backend_->abandon(uniqueSender, requestId);
            return {.error = LinuxPrivilegedAgentServiceError::InvalidSender};
        }
        if (command == LocalAgentCommand::DisconnectSession && response.session && response.session->succeeded() &&
            response.session->state == LocalAgentConnectionState::Disconnected && !response.session->selection)
            clearConnectOwner();
        if (command == LocalAgentCommand::ReleaseProtection && response.session && response.session->succeeded() &&
            response.session->state == LocalAgentConnectionState::Disconnected && !response.session->selection) {
            std::scoped_lock ownerLock(ownerMutex_);
            protectionOwner_.reset();
        }
    }
    LocalAgentWireBytes responseFrame;
    try {
        responseFrame = encodeLocalAgentResponse(response);
    } catch (...) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    if (responseFrame.empty() ||
        responseFrame.size() > MaximumAgentRequestBytes) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        clearWireBytes(responseFrame);
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    if (stateless || linuxAgentReplyIsStateless(response)) {
        if (backendInvoked && !stateless) backend_->abandon(uniqueSender, requestId);
        return {.frame = std::move(responseFrame)};
    }
    try {
        pending_.emplace(
            uniqueSender,
            PendingResponse{
                .sender = caller,
                .requestDigest = *digest,
                .requestId = requestId,
                .action = action,
                .deadlineUnixMilliseconds = deadline,
                .responseFrame = command == LocalAgentCommand::TrafficJournal ? LocalAgentWireBytes{} : responseFrame,
                .allowedUnderReleaseFence = allowedUnderReleaseFence,
            });
    } catch (...) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        clearWireBytes(responseFrame);
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    return {
        .frame = std::move(responseFrame),
        .error = LinuxPrivilegedAgentServiceError::None,
    };
}

LinuxPrivilegedAgentServiceReply
LinuxPrivilegedAgentService::acknowledge(
    std::string uniqueSender,
    LocalAgentWireBytes frame)
{
    if (!isCanonicalLinuxUniqueSender(uniqueSender)) {
        clearWireBytes(frame);
        return {
            .error =
                LinuxPrivilegedAgentServiceError::InvalidSender};
    }
    if (frame.empty() || frame.size() > LinuxOwnerReleaseMaximumFrameBytes) {
        clearWireBytes(frame);
        return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }
    std::scoped_lock lock(mutex_);
    const auto pending = pending_.find(uniqueSender);
    const bool releaseSender = releaseRequest_ && releaseSender_ == uniqueSender;
    if (pending == pending_.end() && !releaseSender) {
        if (const auto replay = replayOwnerRelease(uniqueSender, std::move(frame), true)) return *replay;
        return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
    }
    const auto decoded = decodeResponseAcknowledgement(frame);
    clearWireBytes(frame);
    if (!decoded.decoded()) return {.error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    std::int64_t now = -1;
    try {
        now = configuration_.nowUnixMilliseconds();
    } catch (...) {
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    if (hasCompletedRelease(uniqueSender, *decoded.value))
        return completedRelease(*decoded.value);
    if (releaseSender && releaseRequest_->requestId == *decoded.value)
        return acknowledgeOwnerRelease(uniqueSender, *decoded.value);
    pruneExpired(now);
    const auto current = pending_.find(uniqueSender);
    if (current == pending_.end() || current->second.requestId != *decoded.value) {
        return {
            .error = LinuxPrivilegedAgentServiceError::
                AcknowledgementRejected};
    }
    {
        std::scoped_lock ownerLock(ownerMutex_);
        if (releaseFence_ && !current->second.allowedUnderReleaseFence)
            return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
    }
    if (current->second.action != LinuxAgentAuthorizationAction::None) {
        LinuxAgentAuthorizationResult authorization{
            LinuxAgentAuthorizationResult::Unavailable};
        try {
            authorization = authorizer_->authorize(
                uniqueSender, current->second.action, false);
        } catch (...) {
        }
        if (authorization !=
            LinuxAgentAuthorizationResult::Authorized) {
            return {
                .error = LinuxPrivilegedAgentServiceError::
                    AuthorizationFailure};
        }
    }
    if (current->second.sender.departed->load()) {
        pruneExpired(now);
        return {.error = LinuxPrivilegedAgentServiceError::AcknowledgementRejected};
    }
    {
        try {
            if (!backend_->acknowledge(
                    uniqueSender, *decoded.value)) {
                return {
                    .error = LinuxPrivilegedAgentServiceError::
                        BackendFailure};
            }
        } catch (...) {
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
    }
    auto receipt = encodeResponseAcknowledgementReceipt(
        *decoded.value);
    clearWireBytes(current->second.responseFrame);
    pending_.erase(current);
    return {
        .frame = std::move(receipt),
        .error = LinuxPrivilegedAgentServiceError::None,
    };
}

std::size_t
LinuxPrivilegedAgentService::pendingCallerCount() const noexcept
{
    std::scoped_lock lock(mutex_);
    return pending_.size();
}

void LinuxPrivilegedAgentService::pruneDisconnectedSenders()
{
    std::scoped_lock lock(mutex_);
    pruneExpired((std::numeric_limits<std::int64_t>::min)());
}

void LinuxPrivilegedAgentService::pruneExpired(
    const std::int64_t now) noexcept
{
    if (releaseDeparted_ && releaseDeparted_->load()) {
        releaseRequest_.reset();
        releaseDeparted_.reset();
    }
    for (auto iterator = pending_.begin();
         iterator != pending_.end();) {
        if (iterator->second.deadlineUnixMilliseconds > now && !iterator->second.sender.departed->load()) {
            ++iterator;
            continue;
        }
        backend_->abandon(iterator->first, iterator->second.requestId);
        clearWireBytes(iterator->second.responseFrame);
        iterator = pending_.erase(iterator);
    }
}

std::string_view linuxAgentPolkitActionId(
    const LinuxAgentAuthorizationAction action) noexcept
{
    switch (action) {
    case LinuxAgentAuthorizationAction::None:
        return {};
    case LinuxAgentAuthorizationAction::StageProfile:
        return "app.devour.client.agent.stage-profile";
    case LinuxAgentAuthorizationAction::Connect:
        return "app.devour.client.agent.connect";
    case LinuxAgentAuthorizationAction::Disconnect:
        return "app.devour.client.agent.disconnect";
    case LinuxAgentAuthorizationAction::ManageOtherOwner:
        return "app.devour.client.agent.manage-other-owner";
    case LinuxAgentAuthorizationAction::RestoreNetwork:
        return LinuxNetworkRestoreActionId;
    case LinuxAgentAuthorizationAction::RestoreNetworkInteractive:
        return LinuxNetworkRestoreInteractiveActionId;
    }
    return {};
}

} // namespace devour::agent
