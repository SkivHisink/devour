#pragma once
#include "client/RulesetContract.h"
#include "client/RulesetAuthorityRegistry.h"
namespace devour::client {
using RulesetBlobs = std::map<std::string, std::string>;
struct RulesetDailyInput {
  std::string metadata, master, learned;
  RulesetBlobs masterBlobs, learnedBlobs;
};
struct RulesetFloor {
  std::uint64_t version{0};
  std::string digest;
  bool operator==(const RulesetFloor &) const = default;
};
using RulesetFloors = std::map<std::string, RulesetFloor>;
class VerifiedRulesetBundle {
public:
  [[nodiscard]] const RulesetJson &content() const noexcept { return content_; }
  [[nodiscard]] const RulesetFloors &floors() const noexcept { return floors_; }
  [[nodiscard]] const std::string &digest() const noexcept { return digest_; }
  [[nodiscard]] const std::string &preset() const noexcept { return preset_; }
  [[nodiscard]] std::int64_t issuedAt() const noexcept { return issued_; }
  [[nodiscard]] std::int64_t hardExpiry() const noexcept { return hardExpiry_; }

private:
  friend class RulesetTrustService;
  RulesetJson content_;
  VerifiedRulesetBundle() = default;
  RulesetFloors floors_;
  std::string digest_, preset_;
  std::int64_t issued_{0}, hardExpiry_{0};
};
struct VerifiedRulesetControl {
  bool stopped{true};
  RulesetFloor floor;
  std::int64_t issuedAt{0}, expiresAt{0};

private:
  friend class RulesetTrustService;
  VerifiedRulesetControl() = default;
};
class RulesetTrustService {
public:
  explicit RulesetTrustService(RulesetAuthorities, bool allowSynthetic = false);
  explicit RulesetTrustService(RulesetAuthorityRegistry, bool allowSynthetic = false);
  [[nodiscard]] VerifiedRulesetBundle
  verifyDaily(const RulesetDailyInput &, std::int64_t now,
              const RulesetFloors &floors = {}, bool cached = false) const;
  [[nodiscard]] VerifiedRulesetControl
  verifyControl(std::string_view, std::int64_t now,
                const RulesetFloor &floor = {}) const;
  [[nodiscard]] RulesetJson
  verifyLegacy(std::string_view, const RulesetBlobs &, std::int64_t now,
               const std::vector<std::string> &capabilities,
               std::string_view expectedName = "ru-direct") const;

private:
  const RulesetAuthorityRegistry authorities_;
  bool synthetic_{false};
};
} // namespace devour::client
