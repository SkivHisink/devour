#include "agent/LocalAgentContract.h"
#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/ProfileValidityProof.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::MaximumAgentRequestBytes;
using devour::agent::WindowsNamedPipeAgentServer;
using devour::agent::WindowsNamedPipeServerConfiguration;
using devour::agent::WindowsNamedPipeServerResult;
using devour::agent::WindowsWireGuardAdapterError;
using devour::agent::WindowsWireGuardAdapterHealth;
using devour::agent::WindowsWireGuardAdapterResult;

class FakeLanSession final : public devour::agent::IOpenVpnLanSession {
public:
    explicit FakeLanSession(bool failAck) : failAck_(failAck) {}
    devour::agent::OpenVpnLanStatus connect(devour::agent::OpenVpnLanConnectRequest request, std::string key) override {
        if (request.profile.size() == 0U) throw std::runtime_error("missing synthetic LAN profile");
        // Exceeds the lane's initial I/O deadline: only LAN connect gets 45 s.
        std::this_thread::sleep_for(std::chrono::milliseconds{650});
        state_ = {.error = devour::agent::LocalAgentError::None, .available = true, .connected = true,
            .protectionRetained = true, .interfaceLuid = 0x123456789U, .nativeAuthenticated = true,
            .routes = {"10.20.0.0/16"}};
        pending_ = std::move(key);
        return state_;
    }
    devour::agent::OpenVpnLanStatus disconnect(std::string) override {
        state_.connected = false; state_.nativeAuthenticated = false; state_.interfaceLuid = 0U;
        return state_;
    }
    devour::agent::OpenVpnLanStatus status() override { return state_; }
    devour::agent::OpenVpnLanStatus releaseProtection(std::string) override {
        state_.protectionRetained = false; state_.routes.clear(); return state_;
    }
    bool acknowledge(std::string_view key) noexcept override {
        if (key == pending_) {
            if (failAck_) return false;
            pending_.clear(); ++acknowledgements;
        }
        return true;
    }
    void abandon(std::string_view key) noexcept override {
        if (key != pending_ || pending_.empty()) return;
        state_.connected = false; state_.nativeAuthenticated = false; state_.interfaceLuid = 0U;
        pending_.clear(); ++abandons;
    }
    unsigned acknowledgements{0U};
    unsigned abandons{0U};
private:
    bool failAck_;
    std::string pending_;
    devour::agent::OpenVpnLanStatus state_{.error = devour::agent::LocalAgentError::None, .available = true};
};

class FakeWireGuardAdapter final
    : public devour::agent::IWindowsWireGuardAdapter {
public:
    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        return 1U;
    }

    [[nodiscard]] devour::agent::WindowsWireGuardInstanceResult
    create(
        const devour::agent::AgentProfileCandidate& candidate,
        devour::profile::SecretBytes plaintext) override
    {
        if (plaintext.bytes().empty() || handle_ != Invalid) {
            return {
                .error = handle_ != Invalid
                    ? WindowsWireGuardAdapterError::AlreadyActive
                    : WindowsWireGuardAdapterError::
                          InvalidConfiguration,
            };
        }
        handle_ = 1U;
        candidateId_ = candidate.id;
        return {.handle = handle_};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult destroy(
        const devour::agent::WindowsWireGuardInstanceHandle
            handle) noexcept override
    {
        if (handle == handle_) {
            handle_ = Invalid;
            candidateId_.reset();
        }
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult
    destroyAll() noexcept override
    {
        handle_ = Invalid;
        candidateId_.reset();
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult
    recover() noexcept override
    {
        return destroyAll();
    }

    [[nodiscard]] std::vector<
        devour::agent::WindowsWireGuardInstanceDescriptor>
    instances() const override
    {
        if (handle_ == Invalid || !candidateId_.has_value()) {
            return {};
        }
        return {
            {
                .handle = handle_,
                .candidateId = *candidateId_,
                .interfaceLuid = 7U,
            },
        };
    }

    [[nodiscard]] std::optional<std::string> candidateId(
        const devour::agent::WindowsWireGuardInstanceHandle
            handle) const noexcept override
    {
        return handle == handle_ && handle != Invalid
            ? candidateId_
            : std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        const devour::agent::WindowsWireGuardInstanceHandle
            handle) const noexcept override
    {
        return handle == handle_ && handle != Invalid
            ? std::optional<std::uint64_t>{7U}
            : std::nullopt;
    }

    [[nodiscard]] WindowsWireGuardAdapterHealth health(
        const devour::agent::WindowsWireGuardInstanceHandle
            handle) noexcept override
    {
        return handle == handle_ && handle != Invalid
            ? WindowsWireGuardAdapterHealth{
                  .engineHealthy = true,
                  .nativeAuthenticated = true,
                  .rxObserved = true,
                  .rxBytes = 1024U,
                  .txBytes = 512U,
              }
            : WindowsWireGuardAdapterHealth{
                  .hardFailure = true};
    }

private:
    static constexpr devour::agent::WindowsWireGuardInstanceHandle
        Invalid =
            devour::agent::InvalidWindowsWireGuardInstanceHandle;

    devour::agent::WindowsWireGuardInstanceHandle handle_{Invalid};
    std::optional<std::string> candidateId_;
};

class FakeTunnelHealthProbe final
    : public devour::agent::IWindowsTunnelHealthProbe {
public:
    [[nodiscard]] bool arm(
        const devour::agent::
            WindowsTunnelHealthProbeRequest& request) override
    {
        request_ = request;
        return devour::agent::
            isValidWindowsTunnelHealthProbeRequest(request);
    }

    void stop() noexcept override
    {
        request_.reset();
    }

    [[nodiscard]] devour::agent::
        WindowsTunnelHealthProbeSnapshot
    sample(
        const devour::agent::
            WindowsTunnelHealthProbeRequest& request) noexcept override
    {
        return request_.has_value() && *request_ == request
            ? devour::agent::
                  WindowsTunnelHealthProbeSnapshot{
                      .ready = true,
                      .dnsHealthy = true,
                      .egressHealthy = true,
                  }
            : devour::agent::
                  WindowsTunnelHealthProbeSnapshot{
                      .hardFailure = true,
                  };
    }

private:
    std::optional<devour::agent::
        WindowsTunnelHealthProbeRequest> request_;
};

[[nodiscard]] std::string narrowAscii(
    const std::wstring& value)
{
    std::string result;
    result.reserve(value.size());
    for (const wchar_t character : value) {
        if (character < 0 || character > 0x7f) {
            throw std::invalid_argument("non-ASCII argument");
        }
        result.push_back(static_cast<char>(character));
    }
    return result;
}

void rawFrameWrite(
    const HANDLE pipe,
    devour::agent::LocalAgentWireBytes frame)
{
    const auto size =
        static_cast<std::uint32_t>(frame.size());
    const std::array<std::uint8_t, 4U> header{
        static_cast<std::uint8_t>(size >> 24U),
        static_cast<std::uint8_t>(size >> 16U),
        static_cast<std::uint8_t>(size >> 8U),
        static_cast<std::uint8_t>(size)};
    DWORD written = 0U;
    if (!WriteFile(pipe, header.data(), 4U, &written, nullptr) ||
        written != 4U ||
        !WriteFile(pipe, frame.data(), size, &written, nullptr) ||
        written != size) {
        throw std::runtime_error("raw frame write failed");
    }
}

[[nodiscard]] devour::agent::LocalAgentWireBytes rawFrameRead(
    const HANDLE pipe)
{
    std::array<std::uint8_t, 4U> header{};
    DWORD read = 0U;
    if (!ReadFile(pipe, header.data(), 4U, &read, nullptr) ||
        read != 4U) {
        throw std::runtime_error("raw frame header read failed");
    }
    const auto size =
        (static_cast<std::uint32_t>(header[0]) << 24U) |
        (static_cast<std::uint32_t>(header[1]) << 16U) |
        (static_cast<std::uint32_t>(header[2]) << 8U) |
        header[3];
    if (size == 0U ||
        size > devour::agent::MaximumAgentRequestBytes) {
        throw std::runtime_error("raw frame size invalid");
    }
    devour::agent::LocalAgentWireBytes frame(size);
    std::size_t offset = 0U;
    while (offset < frame.size()) {
        if (!ReadFile(
                pipe,
                frame.data() + offset,
                static_cast<DWORD>(frame.size() - offset),
                &read,
                nullptr) ||
            read == 0U) {
            throw std::runtime_error("raw frame body read failed");
        }
        offset += read;
    }
    return frame;
}

void serveMalformedPayloadResponse(
    const std::wstring& pipeName)
{
    HANDLE pipe = CreateNamedPipeW(
        pipeName.c_str(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1U,
        devour::agent::MaximumAgentRequestBytes,
        devour::agent::MaximumAgentRequestBytes,
        0U,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("raw pipe create failed");
    }
    const auto closePipe = [&] {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    };
    if (!ConnectNamedPipe(pipe, nullptr) &&
        GetLastError() != ERROR_PIPE_CONNECTED) {
        closePipe();
        throw std::runtime_error("raw pipe connect failed");
    }

    const auto clientHello =
        devour::agent::decodeClientHello(rawFrameRead(pipe));
    if (!clientHello.decoded()) {
        closePipe();
        throw std::runtime_error("raw client hello invalid");
    }
    devour::agent::LocalAgentNonce serverNonce{};
    serverNonce.fill(0x5aU);
    rawFrameWrite(
        pipe,
        devour::agent::encodeServerHello(
            *clientHello.value, serverNonce));
    const auto clientFinish =
        devour::agent::decodeClientFinish(rawFrameRead(pipe));
    if (!clientFinish.decoded() ||
        *clientFinish.value != serverNonce) {
        closePipe();
        throw std::runtime_error("raw client finish invalid");
    }

    const auto request =
        devour::agent::decodeLocalAgentRequest(rawFrameRead(pipe));
    if (!request.decoded()) {
        closePipe();
        throw std::runtime_error("raw request invalid");
    }
    rawFrameWrite(
        pipe,
        devour::agent::encodeLocalAgentResponse({
            .requestId = request.value->context.requestId,
            .error = devour::agent::LocalAgentError::None,
        }));
    const auto acknowledgement =
        devour::agent::decodeResponseAcknowledgement(
            rawFrameRead(pipe));
    if (!acknowledgement.decoded() ||
        *acknowledgement.value !=
            request.value->context.requestId) {
        closePipe();
        throw std::runtime_error("raw acknowledgement invalid");
    }
    rawFrameWrite(
        pipe,
        devour::agent::encodeResponseAcknowledgementReceipt(
            request.value->context.requestId));
    closePipe();
}

void serveMalformedPayloadResponses(
    const std::wstring& pipeName,
    const std::size_t connections)
{
    for (std::size_t index = 0U; index < connections; ++index) {
        serveMalformedPayloadResponse(pipeName);
    }
}

[[nodiscard]] WindowsNamedPipeServerResult expectedResult(
    const std::wstring& mode)
{
    if (mode == L"happy") {
        return WindowsNamedPipeServerResult::Served;
    }
    if (mode == L"unknown-then-happy") {
        return WindowsNamedPipeServerResult::Served;
    }
    if (mode == L"standby-malformed-payload") {
        return WindowsNamedPipeServerResult::Served;
    }
    if (mode == L"session" || mode == L"session-status-no-ack" || mode == L"session-status-wrong-ack") {
        return WindowsNamedPipeServerResult::Served;
    }
    if (mode == L"unauthorized") {
        return WindowsNamedPipeServerResult::Unauthorized;
    }
    if (mode == L"invalid-handshake") {
        return WindowsNamedPipeServerResult::InvalidRequest;
    }
    throw std::invalid_argument("unknown mode");
}

} // namespace

int wmain(int argc, wchar_t* argv[])
{
    if (argc != 7) {
        return 64;
    }
    try {
        const std::wstring mode(argv[1]);
        const bool sessionMode = mode == L"session" || mode == L"session-status-no-ack" ||
            mode == L"session-status-wrong-ack";
        const std::size_t connections =
            static_cast<std::size_t>(std::stoul(argv[5]));
        if (connections == 0U || connections > 16U) {
            return 64;
        }
        if (mode == L"standby-malformed-payload") {
            serveMalformedPayloadResponses(argv[2], connections);
            return 0;
        }
        const std::filesystem::path stateDirectory(argv[6]);
        if (mode == L"lan" || mode == L"lan-ack-fail" || mode == L"lan-no-ack" || mode == L"lan-wrong-ack") {
            const auto lan = std::make_shared<FakeLanSession>(mode == L"lan-ack-fail");
            // The successful cross-process fixture must have time to admit
            // and hash the client's image under concurrent CTest load.
            const auto requestTimeout = mode == L"lan" ? std::chrono::milliseconds{3000} : std::chrono::milliseconds{500};
            WindowsNamedPipeAgentServer server({
                .pipeName = argv[2], .allowedClientSid = argv[3], .allowedClientImageSha256 = narrowAscii(argv[4]),
                .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes},
                .acceptTimeout = std::chrono::seconds{5}, .requestTimeout = requestTimeout,
                .openVpnLanSession = lan, .openVpnLanCommandsOnly = true,
            });
            for (std::size_t index = 0U; index < connections; ++index) {
                const auto result = server.serveOne();
                const auto expected = index == 0U && mode != L"lan"
                    ? (mode == L"lan-wrong-ack" ? WindowsNamedPipeServerResult::InvalidRequest : WindowsNamedPipeServerResult::IoFailure)
                    : WindowsNamedPipeServerResult::Served;
                if (result != expected) return 10 + static_cast<int>(result);
            }
            if (server.stagedProfileCount() != 0U || !std::filesystem::is_empty(stateDirectory)) return 30;
            return mode == L"lan" ? (lan->acknowledgements == 1U && lan->abandons == 0U ? 0 : 31)
                : (lan->abandons == 1U && lan->acknowledgements == 0U ? 0 : 32);
        }
        devour::agent::
            WindowsDpapiAgentEncryptionIdentityStore
                identityStore(stateDirectory);
        auto identity = identityStore.loadOrCreate();
        if (!identity.loaded()) {
            throw std::runtime_error(
                "identity load failed");
        }
        const auto validityClock =
            std::make_shared<devour::agent::AuthenticatedProfileValidityClock>(
                std::make_shared<devour::agent::SystemProfileValidityClock>(),
                *identity.material);
        auto stageJournal = std::make_shared<
            devour::agent::WindowsStageProfileJournal>(
            stateDirectory, validityClock);
        std::shared_ptr<
            devour::agent::WindowsWireGuardSession>
            session;
        if (sessionMode) {
            auto sessionIdentity =
                identityStore.loadOrCreate();
            if (!sessionIdentity.loaded()) {
                throw std::runtime_error(
                    "session identity load failed");
            }
            session = std::make_shared<
                devour::agent::WindowsWireGuardSession>(
                std::make_shared<
                    const devour::agent::
                        AgentEncryptionIdentityMaterial>(
                    std::move(
                        *sessionIdentity.material)),
                stageJournal,
                std::make_shared<
                    devour::agent::
                        WindowsWireGuardSessionJournal>(
                    stateDirectory),
                std::make_shared<FakeWireGuardAdapter>(),
                std::make_shared<FakeTunnelHealthProbe>(),
                std::shared_ptr<devour::agent::IWindowsWireGuardConnectWatchdog>{},
                std::shared_ptr<devour::failover::INetworkScopeProvider>{},
                validityClock,
                [] { return true; },
                [](const std::uint64_t luid) -> std::optional<devour::agent::WindowsTunnelRouteAddresses> {
                    return devour::agent::WindowsTunnelRouteAddresses{
                        .interfaceLuid = luid,
                        .sourceAddresses = {"10.7.0.2", "fd00::2"},
                        .dnsServers = {"10.7.0.1", "fd00::1"},
                    };
                });
            if (!session->recover().succeeded()) {
                throw std::runtime_error(
                    "session recovery failed");
            }
        }
        WindowsNamedPipeAgentServer server(
            WindowsNamedPipeServerConfiguration{
                .pipeName = argv[2],
                .allowedClientSid = argv[3],
                .allowedClientImageSha256 =
                    narrowAscii(argv[4]),
                .capabilities =
                    LocalAgentCapabilities{
                        .available = true,
                        .protocolVersion =
                            LocalAgentProtocolVersion,
                        .maximumRequestBytes =
                            MaximumAgentRequestBytes,
                        .supportedProtocols =
                            {"wg_adaptive"},
                        .sessionCommandsAvailable =
                            sessionMode,
                        .healthCommandAvailable =
                            sessionMode,
                    },
                .encryptionIdentityMaterial =
                    std::move(*identity.material),
                .stageJournal =
                    std::move(stageJournal),
                .session = std::move(session),
                .acceptTimeout = std::chrono::seconds(10),
                .requestTimeout = std::chrono::seconds(10),
                .maximumDeadlineHorizon =
                    std::chrono::seconds(30),
                .validityClock = validityClock,
            });
        const auto expected = expectedResult(mode);
        for (std::size_t index = 0;
             index < connections;
             ++index) {
            const auto result = server.serveOne();
            const auto operationExpected = index == 0U && mode == L"session-status-no-ack"
                ? WindowsNamedPipeServerResult::IoFailure
                : index == 0U && mode == L"session-status-wrong-ack"
                ? WindowsNamedPipeServerResult::InvalidRequest
                : index == 0U && mode == L"unknown-then-happy"
                ? WindowsNamedPipeServerResult::InvalidRequest
                : expected;
            if (result != operationExpected) {
                return 10 +
                    static_cast<int>(result);
            }
        }
        if ((mode == L"happy" || sessionMode) &&
            server.stagedProfileCount() != 1U) {
            return 3;
        }
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}

#else

int main()
{
    return 77;
}

#endif
