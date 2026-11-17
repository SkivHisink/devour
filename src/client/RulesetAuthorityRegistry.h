#pragma once
#include "profile/ManifestTrust.h"
#include <map>
#include <memory>
#include <string_view>

namespace devour::client {
struct RulesetAuthorities {
  profile::TrustedSigningKeys master, learned, online, release;
  std::map<std::string, profile::TrustedSigningKeys> onlineAliases;
};
enum class RulesetAuthorityRole { Master, Learned, Online, Release };
class RulesetAuthorityRegistry;
// A ring never becomes an unbound map at a verifier boundary. Even an empty
// C12 ring carries all known public identities and its immutable role.
class RulesetBoundKeyRing final {
public:
  [[nodiscard]] RulesetAuthorityRole role() const noexcept { return role_; }
  [[nodiscard]] const profile::Ed25519PublicKey &key(
      RulesetAuthorityRole expectedRole, std::string_view id) const;
  [[nodiscard]] bool empty() const noexcept;
private:
  friend class RulesetAuthorityRegistry;
  RulesetBoundKeyRing(RulesetAuthorityRole, std::shared_ptr<const RulesetAuthorities>);
  RulesetAuthorityRole role_;
  std::shared_ptr<const RulesetAuthorities> context_;
};
class RulesetAuthorityRegistry final {
public:
  // Raw maps are explicitly trusted assembly input for all four roles.
  explicit RulesetAuthorityRegistry(RulesetAuthorities);
  // Copying a typed ring retains its COMPLETE registry, not just its keys.
  RulesetAuthorityRegistry(RulesetAuthorityRole, const RulesetBoundKeyRing &);
  [[nodiscard]] RulesetBoundKeyRing ring(RulesetAuthorityRole) const;
  [[nodiscard]] RulesetBoundKeyRing onlineAlias(std::string_view) const;
  void requireRing(RulesetAuthorityRole, const RulesetBoundKeyRing &) const;
  void requireRing(RulesetAuthorityRole, const profile::TrustedSigningKeys &) const;
  [[nodiscard]] RulesetAuthorityRegistry extended(
      RulesetAuthorityRole, const RulesetBoundKeyRing &) const;
private:
  const std::shared_ptr<const RulesetAuthorities> context_;
};
} // namespace devour::client
