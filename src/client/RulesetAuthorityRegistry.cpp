#include "client/RulesetAuthorityRegistry.h"
#include "client/RulesetContract.h"
#include <regex>
#include <set>

namespace devour::client {
namespace {
[[noreturn]] void fail(const char *code) { throw RulesetRefusal(code); }
const profile::TrustedSigningKeys &keys(const RulesetAuthorities &a, RulesetAuthorityRole role) {
  switch (role) {
  case RulesetAuthorityRole::Master: return a.master;
  case RulesetAuthorityRole::Learned: return a.learned;
  case RulesetAuthorityRole::Online: return a.online;
  case RulesetAuthorityRole::Release: return a.release;
  }
  fail("authority_wrong_role_registry");
}
bool equalContext(const RulesetAuthorities &a, const RulesetAuthorities &b) {
  return a.master == b.master && a.learned == b.learned &&
      a.online == b.online && a.release == b.release;
}
void validate(const RulesetAuthorities &a) {
  std::set<std::string> ids;
  std::set<profile::Ed25519PublicKey> bytes;
  for (auto role : {RulesetAuthorityRole::Master, RulesetAuthorityRole::Learned,
                    RulesetAuthorityRole::Online, RulesetAuthorityRole::Release}) {
    for (const auto &[id, value] : keys(a, role)) {
      if (!std::regex_match(id, std::regex("[a-z0-9][a-z0-9._-]{0,63}"))) fail("invalid_authority");
      if (!ids.insert(id).second || !bytes.insert(value).second) fail("authority_collision");
    }
  }
  for (const auto &[label, alias] : a.onlineAliases)
    if ((label != "s6a" && label != "transport-policy" && label != "online-metadata-stop") || alias != a.online)
      fail("authority_alias_registry_mismatch");
}
} // namespace
RulesetBoundKeyRing::RulesetBoundKeyRing(RulesetAuthorityRole role, std::shared_ptr<const RulesetAuthorities> context)
    : role_(role), context_(std::move(context)) {}
bool RulesetBoundKeyRing::empty() const noexcept { return keys(*context_, role_).empty(); }
const profile::Ed25519PublicKey &RulesetBoundKeyRing::key(RulesetAuthorityRole expected, std::string_view id) const {
  if (role_ != expected) fail("authority_wrong_role_registry");
  const auto &material = keys(*context_, role_);
  const auto found = material.find(std::string(id));
  if (found == material.end()) fail("untrusted_authority");
  return found->second;
}
RulesetAuthorityRegistry::RulesetAuthorityRegistry(RulesetAuthorities a)
    : context_(std::make_shared<const RulesetAuthorities>(std::move(a))) { validate(*context_); }
RulesetAuthorityRegistry::RulesetAuthorityRegistry(RulesetAuthorityRole role, const RulesetBoundKeyRing &bound)
    : context_(bound.context_) { if (bound.role_ != role) fail("authority_wrong_role_registry"); }
RulesetBoundKeyRing RulesetAuthorityRegistry::ring(RulesetAuthorityRole role) const {
  (void)keys(*context_, role); return RulesetBoundKeyRing(role, context_);
}
RulesetBoundKeyRing RulesetAuthorityRegistry::onlineAlias(std::string_view label) const {
  if (label != "online" && label != "s6a" && label != "transport-policy" && label != "online-metadata-stop")
    fail("authority_registry_role");
  return ring(RulesetAuthorityRole::Online);
}
void RulesetAuthorityRegistry::requireRing(RulesetAuthorityRole role, const RulesetBoundKeyRing &bound) const {
  if (bound.role_ != role) fail("authority_wrong_role_registry");
  if (!equalContext(*context_, *bound.context_)) fail("authority_context_lost_or_changed");
}
void RulesetAuthorityRegistry::requireRing(RulesetAuthorityRole role, const profile::TrustedSigningKeys &raw) const {
  if (keys(*context_, role) != raw) fail("authority_wrong_role_registry");
}
RulesetAuthorityRegistry RulesetAuthorityRegistry::extended(RulesetAuthorityRole role, const RulesetBoundKeyRing &incoming) const {
  requireRing(role, incoming); // All roles are assembled up front, including gated C12.
  return *this; // Neither existing nor incoming context can be dropped or changed.
}
} // namespace devour::client
