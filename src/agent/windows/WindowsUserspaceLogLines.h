#pragma once

#ifdef _WIN32

#include <cstddef>
#include <string>
#include <string_view>

namespace devour::agent {

// Splits the engine's log stream into lines, in order and bounded: a line
// longer than MaximumLineBytes is dropped whole - up to and including its own
// newline, however it arrives in chunks - so no tail of it is ever taken for
// a line of its own.
class WindowsUserspaceLogLines {
public:
    static constexpr std::size_t MaximumLineBytes = 4096U;

    // Calls `line(std::string_view)` for each complete line in `chunk`.
    template <typename Callback>
    void feed(std::string_view chunk, Callback&& line)
    {
        for (;;) {
            const auto end = chunk.find('\n');
            if (end == std::string_view::npos) {
                if (!discarding_) {
                    if (pending_.size() + chunk.size() > MaximumLineBytes) {
                        pending_.clear();
                        discarding_ = true;
                    } else {
                        pending_.append(chunk);
                    }
                }
                return;
            }
            const std::string_view piece = chunk.substr(0U, end);
            chunk.remove_prefix(end + 1U);
            if (discarding_) {
                discarding_ = false;
                continue;
            }
            if (pending_.size() + piece.size() > MaximumLineBytes) {
                pending_.clear();
                continue;
            }
            if (pending_.empty()) {
                line(piece);
            } else {
                pending_.append(piece);
                line(std::string_view(pending_));
                pending_.clear();
            }
        }
    }

private:
    std::string pending_;
    bool discarding_{false};
};


} // namespace devour::agent

#endif
