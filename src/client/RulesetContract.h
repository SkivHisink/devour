#pragma once
#include <cstdint>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
namespace devour::client {
using RulesetJson = nlohmann::json;
inline constexpr std::uint64_t RulesetMaximumVersion = 9007199254740991ULL;
inline constexpr std::int64_t RulesetLkgSeconds = 86400;
class RulesetRefusal final : public std::runtime_error {
public:
  explicit RulesetRefusal(const char *code) : std::runtime_error(code) {}
};
[[nodiscard]] RulesetJson parseRulesetJson(std::string_view raw,
                                           std::size_t budget = 65536);
[[nodiscard]] std::string canonicalRulesetJson(const RulesetJson &value);
[[nodiscard]] std::string rulesetSha256(std::string_view raw);
[[nodiscard]] std::int64_t rulesetTimestamp(const RulesetJson &value);
void validateRulesetSchema(const RulesetJson &value, std::string_view schema);
[[nodiscard]] std::string normalizeRulesetDomain(std::string_view name);
[[nodiscard]] RulesetJson normalizeRulesetRecords(
    const RulesetJson &records, bool synthetic,
    const std::optional<RulesetJson> &learned = std::nullopt);
[[nodiscard]] RulesetJson validateRulesetContent(const RulesetJson &content,
                                                 bool allowSynthetic = false);
[[nodiscard]] RulesetJson rulesetContentRecords(const RulesetJson &content);
enum class RulesetAction { Vpn, Direct };
struct RulesetDestination {
  std::string preset{"ru-direct"};
  std::optional<std::string> domain, destinationIp;
  bool dnsFailed{false};
  std::optional<std::string> protocol;
  std::optional<std::uint32_t> destinationPort;
  std::int64_t now{0};
};
class RulesetEvaluator {
public:
  RulesetEvaluator(RulesetJson content, bool allowSynthetic,
                   const std::vector<std::string> &capabilities);
  [[nodiscard]] RulesetAction decide(const RulesetDestination &) const noexcept;

private:
  RulesetJson content_;
};
} // namespace devour::client
