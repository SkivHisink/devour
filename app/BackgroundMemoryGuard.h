#pragma once

#include <QObject>
#include <QTimer>

#include <cstdint>
#include <functional>
#include <optional>

namespace devour::app {

// Samples this process only. The stop callback latches background work off;
// it never disconnects a tunnel or changes the agent's protection policy.
class BackgroundMemoryGuard final : public QObject {
public:
    static constexpr std::uint64_t DefaultLimitBytes = 1024ULL * 1024ULL * 1024ULL;
    using Probe = std::function<std::optional<std::uint64_t>()>;
    explicit BackgroundMemoryGuard(std::function<void()> stopBackgroundWork,
        QObject* parent = nullptr, Probe probe = {},
        std::uint64_t limitBytes = DefaultLimitBytes, bool startTimer = true);

    void sampleNow();
    void setApplicationActive(bool active);
    [[nodiscard]] bool tripped() const noexcept { return tripped_; }
    [[nodiscard]] static std::optional<std::uint64_t> privateBytes() noexcept;

private:
    QTimer timer_;
    Probe probe_;
    std::function<void()> stopBackgroundWork_;
    std::uint64_t limitBytes_;
    bool tripped_{false};
    bool applicationActive_{true};
    bool resumeSampling_{false};
};

} // namespace devour::app
