#pragma once
#include "control/RuntimeIdentity.h"
#include <chrono>
#include <span>
#include <vector>
namespace devour::control {
// Unwired native transport. Construction/connection/I/O are A12-only on this PC.
// Byte framing is a network-order uint32 length followed by bounded payload,
// exactly the ControlProtocol frame. Callers pass/receive payload bytes only.
// The server must authenticate the held peer before accepting any command.
// One host pump externally serializes accept/read/write/close per object.
// Native registry and held-peer observations support concurrent verification.
class WindowsRuntimePipe final {
public:
    [[nodiscard]] static std::unique_ptr<WindowsRuntimePipe> createServer(const RuntimeEndpointPolicy&);
    [[nodiscard]] static std::unique_ptr<WindowsRuntimePipe> connectClient(
        const RuntimeEndpointPolicy&,std::chrono::milliseconds);
    ~WindowsRuntimePipe();
    WindowsRuntimePipe(const WindowsRuntimePipe&)=delete;
    WindowsRuntimePipe& operator=(const WindowsRuntimePipe&)=delete;
    [[nodiscard]] bool accept(std::chrono::milliseconds);
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> readFrame(std::chrono::milliseconds);
    [[nodiscard]] bool writeFrame(std::span<const std::uint8_t>,std::chrono::milliseconds);
    [[nodiscard]] std::uintptr_t nativeHandle() const noexcept { return handle_; }
    [[nodiscard]] const RuntimeEndpointPolicy& policy() const noexcept { return policy_; }
    void close() noexcept;
private:
    WindowsRuntimePipe(std::uintptr_t,RuntimeEndpointPolicy,bool);
    std::uintptr_t handle_{};
    RuntimeEndpointPolicy policy_;
    bool server_{};
};
}
