#include "client_runtime/RuntimeOwnerLease.h"

#include <charconv>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace devour::client_runtime {

const char* runtimeOwnerError(const RuntimeOwnerStatus status) noexcept
{
    switch (status) {
    case RuntimeOwnerStatus::Acquired: return "";
    case RuntimeOwnerStatus::OwnerConflict: return "owner_conflict";
    case RuntimeOwnerStatus::Unavailable: return "owner_unavailable";
    }
    return "owner_unavailable";
}

std::string runtimeOwnerNamespace(const std::string& canonicalSid)
{
    const std::string_view sid(canonicalSid);
    if (!sid.starts_with("S-1-")) throw std::invalid_argument("invalid principal SID");
    std::size_t offset=4U, fields=0U;
    while (offset < sid.size()) {
        const auto end=sid.find('-',offset);
        const auto part=sid.substr(offset,end==sid.npos ? sid.size()-offset : end-offset);
        std::uint64_t value{};
        const auto parsed=std::from_chars(part.data(),part.data()+part.size(),value);
        const auto maximum=fields==0U ? ((std::uint64_t{1}<<48U)-1U) : std::numeric_limits<std::uint32_t>::max();
        if (part.empty() || (part.size()>1U && part.front()=='0') || parsed.ec!=std::errc{} ||
            parsed.ptr!=part.data()+part.size() || value>maximum || ++fields>16U)
            throw std::invalid_argument("invalid principal SID");
        if (end==sid.npos) break;
        offset=end+1U;
        if (offset==sid.size()) throw std::invalid_argument("invalid principal SID");
    }
    if (fields<2U) throw std::invalid_argument("invalid principal SID");
    return "Global\\Devour.ClientRuntime.Owner.v1."+canonicalSid;
}

} // namespace devour::client_runtime
