#pragma once

#include <cstdint>

namespace devour::client {

inline constexpr std::uint32_t MaximumCatalogRefreshRetryAttempt = 63U;

struct CatalogRefreshState {
    std::int64_t nextAttemptUnixMilliseconds{0};
    std::uint32_t retryAttempt{0};
};

enum class CatalogRefreshStateStoreError {
    None,
    NotFound,
    InvalidState,
    ProtectFailure,
    UnprotectFailure,
    ReadFailure,
    WriteFailure,
    LockFailure,
};

struct CatalogRefreshStateLoad {
    CatalogRefreshState state;
    CatalogRefreshStateStoreError error{
        CatalogRefreshStateStoreError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == CatalogRefreshStateStoreError::None;
    }
};

class ICatalogRefreshStateStore {
public:
    [[nodiscard]] virtual CatalogRefreshStateLoad load() = 0;
    [[nodiscard]] virtual CatalogRefreshStateStoreError save(
        const CatalogRefreshState& state) = 0;
    virtual ~ICatalogRefreshStateStore() = default;
};

[[nodiscard]] bool isValidCatalogRefreshState(
    const CatalogRefreshState& state) noexcept;

[[nodiscard]] const char* catalogRefreshStateStoreErrorCode(
    CatalogRefreshStateStoreError error) noexcept;

} // namespace devour::client
