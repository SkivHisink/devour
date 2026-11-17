#pragma once
#include <string>
#include <string_view>
#include <vector>
namespace devour::agent {
struct WindowsIndividualUserEvidence {
    bool canonical{},local{},normalSamUser{},disabled{},nonUser{},protectedProfile{},interactiveUser{},retainedUserProof{};
};
[[nodiscard]] bool individualWindowsUserAdmitted(const WindowsIndividualUserEvidence&) noexcept;
[[nodiscard]] WindowsIndividualUserEvidence observeWindowsIndividualUser(std::string_view) noexcept;
[[nodiscard]] bool windowsSidIsIndividualUser(std::string_view) noexcept;
// Administrative caller under the existing user-policy lock only. Pure readers
// never write account proof. No remote account/domain lookup is performed.
[[nodiscard]] bool retainWindowsIndividualUserProof(std::string_view) noexcept;
}
