#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <mutex>
#include <utility>

namespace devour::agent::detail {

// A kernel may retain an OVERLAPPED and its buffer after CancelIoEx returns.
// Reserve a fixed slot before issuing I/O, then either release that slot after
// completion or keep the whole operation alive until a later terminal check.
// Raw retained pointers intentionally survive static destruction: process exit
// is the final boundary for kernel operations that never acknowledge cancel.
template<class Operation, std::size_t Capacity>
class WindowsPipeIoRetention final {
    static_assert(Capacity != 0U);
    struct Slot {
        bool reserved{false};
        Operation* retained{nullptr};
    };

public:
    class Lease final {
    public:
        Lease() noexcept = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease(Lease&& other) noexcept
            : owner_(std::exchange(other.owner_, nullptr)), index_(other.index_) {}
        Lease& operator=(Lease&&) = delete;
        ~Lease() { release(); }

        explicit operator bool() const noexcept { return owner_ != nullptr; }

        void retain(std::unique_ptr<Operation>& operation) noexcept
        {
            if (!owner_ || !operation) return;
            std::lock_guard lock(owner_->mutex_);
            owner_->slots_[index_].retained = operation.release();
            owner_ = nullptr; // The slot remains reserved until terminal.
        }

    private:
        friend class WindowsPipeIoRetention;
        Lease(WindowsPipeIoRetention* owner, std::size_t index) noexcept
            : owner_(owner), index_(index) {}
        void release() noexcept
        {
            if (!owner_) return;
            std::lock_guard lock(owner_->mutex_);
            owner_->slots_[index_].reserved = false;
            owner_ = nullptr;
        }
        WindowsPipeIoRetention* owner_{nullptr};
        std::size_t index_{0U};
    };

    template<class IsTerminal>
    [[nodiscard]] Lease acquire(IsTerminal&& terminal)
    {
        std::lock_guard lock(mutex_);
        for (auto& slot : slots_) {
            if (slot.retained && terminal(*slot.retained)) {
                delete slot.retained;
                slot = {};
            }
        }
        for (std::size_t index = 0U; index != slots_.size(); ++index) {
            if (!slots_[index].reserved) {
                slots_[index].reserved = true;
                return Lease(this, index);
            }
        }
        return {};
    }

private:
    std::mutex mutex_;
    std::array<Slot, Capacity> slots_{};
};

} // namespace devour::agent::detail
