#include "client/RulesetTrust.h"
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <openssl/evp.h>
#include <sstream>

using namespace devour::client;
namespace {
void expect(bool v, const char *message) {
  if (!v)
    throw std::runtime_error(message);
}
void refuses(const std::function<void()> &f) {
  bool rejected = false;
  try {
    f();
  } catch (const std::exception &) {
    rejected = true;
  }
  expect(rejected, "refusal required");
}
std::string read(std::string p) {
  std::ifstream f(p, std::ios::binary);
  if (!f)
    throw std::runtime_error("fixture unavailable");
  return {std::istreambuf_iterator<char>(f), {}};
}
std::string bytes(const RulesetJson &j) {
  return j.is_string() ? j.get<std::string>() : canonicalRulesetJson(j);
}
devour::profile::TrustedSigningKeys keys(const RulesetJson &ring) {
  devour::profile::TrustedSigningKeys out;
  for (auto it = ring.begin(); it != ring.end(); ++it) {
    auto s = it.value().get<std::string>();
    expect(s.size() == 64, "public key size");
    devour::profile::Ed25519PublicKey key{};
    for (std::size_t i = 0; i < 32; ++i) {
      unsigned n = 0;
      std::istringstream(s.substr(i * 2, 2)) >> std::hex >> n;
      key[i] = static_cast<std::uint8_t>(n);
    }
    out.emplace(it.key(), key);
  }
  return out;
}
RulesetBlobs blobs(const RulesetJson &j) {
  RulesetBlobs out;
  for (auto it = j.begin(); it != j.end(); ++it)
    out[it.key()] = bytes(it.value());
  return out;
}
std::string sign(RulesetJson doc, unsigned char seed) {
  auto id = doc["signature"]["key_id"];
  doc.erase("signature");
  auto raw = canonicalRulesetJson(doc);
  std::array<unsigned char, 32> material{};
  material.fill(seed);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, material.data(),
                                   32),
      EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                              EVP_MD_CTX_free);
  std::array<unsigned char, 64> sig{};
  std::size_t n = 64;
  expect(key && ctx &&
             EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr,
                                key.get()) == 1 &&
             EVP_DigestSign(ctx.get(), sig.data(), &n,
                            reinterpret_cast<const unsigned char *>(raw.data()),
                            raw.size()) == 1,
         "synthetic signing");
  std::array<unsigned char, 89> b64{};
  EVP_EncodeBlock(b64.data(), sig.data(), 64);
  doc["signature"] = {
      {"alg", "ed25519"},
      {"canonicalization", "devour-json-v1"},
      {"key_id", id},
      {"value", std::string(reinterpret_cast<char *>(b64.data()), 88)}};
  return canonicalRulesetJson(doc);
}
} // namespace
int main() {
  try {
    auto f = RulesetJson::parse(
        read(std::string(DEVOUR_W2_FIXTURE_DIR) + "/golden.json"));
    RulesetAuthorities a{keys(f["keys"]["master"]), keys(f["keys"]["learned"]),
                         keys(f["keys"]["online"]), keys(f["keys"]["release"])};
    a.onlineAliases = {{"s6a", a.online},
                       {"transport-policy", a.online},
                       {"online-metadata-stop", a.online}};
    const auto &d = f["daily"];
    RulesetDailyInput in{bytes(d["metadata"]), bytes(d["master"]),
                         bytes(d["learned"]), blobs(d["master_blobs"]),
                         blobs(d["learned_blobs"])};
    auto now = f["now"].get<std::int64_t>();
    RulesetTrustService trust(a, true);
    RulesetAuthorityRegistry registry(a);
    registry.requireRing(RulesetAuthorityRole::Online, a.online);
    refuses(
        [&] { registry.requireRing(RulesetAuthorityRole::Online, a.learned); });
    const auto boundLearned = registry.ring(RulesetAuthorityRole::Learned);
    refuses([&] { (void)RulesetAuthorityRegistry(RulesetAuthorityRole::Online, boundLearned); });
    refuses([&] { (void)boundLearned.key(RulesetAuthorityRole::Online, a.learned.begin()->first); });
    RulesetAuthorityRegistry copied(RulesetAuthorityRole::Learned, boundLearned);
    copied.requireRing(RulesetAuthorityRole::Release, registry.ring(RulesetAuthorityRole::Release));
    auto changedContext = a;
    changedContext.release.begin()->second[0] ^= 1;
    RulesetAuthorityRegistry different(changedContext);
    refuses([&] { (void)registry.extended(RulesetAuthorityRole::Master, different.ring(RulesetAuthorityRole::Master)); });
    auto sameContext = registry.extended(RulesetAuthorityRole::Master, copied.ring(RulesetAuthorityRole::Master));
    sameContext.requireRing(RulesetAuthorityRole::Online, registry.onlineAlias("s6a"));
    auto gated = a; gated.release.clear();
    RulesetAuthorityRegistry gatedRegistry(gated);
    auto emptyRing = gatedRegistry.ring(RulesetAuthorityRole::Release);
    RulesetAuthorityRegistry emptyCopy(RulesetAuthorityRole::Release, emptyRing);
    emptyCopy.requireRing(RulesetAuthorityRole::Online, gatedRegistry.ring(RulesetAuthorityRole::Online));
    refuses([&] { emptyCopy.requireRing(RulesetAuthorityRole::Master, registry.ring(RulesetAuthorityRole::Master)); });
    auto missingOnline = a; missingOnline.online.clear(); missingOnline.onlineAliases.clear();
    refuses([&] { (void)RulesetTrustService(missingOnline, true); });
    std::cout << "[PASS] immutable four-role context / bound-ring copy / extension / empty ring\n";
    for (auto role :
         {RulesetAuthorityRole::Master, RulesetAuthorityRole::Learned,
          RulesetAuthorityRole::Online}) {
      auto c = a;
      const auto &material = role == RulesetAuthorityRole::Master ? a.master :
          role == RulesetAuthorityRole::Learned ? a.learned : a.online;
      c.release = material;
      refuses([&] { (void)RulesetTrustService(c, true); });
      c = a;
      c.release.begin()->second = material.begin()->second;
      refuses([&] { (void)RulesetTrustService(c, true); });
    }
    auto alias = a;
    alias.onlineAliases["s6a"] = a.learned;
    refuses([&] { (void)RulesetTrustService(alias, true); });
    alias = a;
    alias.onlineAliases["unknown"] = a.online;
    refuses([&] { (void)RulesetTrustService(alias, true); });
    auto verified = trust.verifyDaily(in, now);
    expect(verified.content() == f["content"], "reference composite");
    expect(verified.digest() ==
               rulesetSha256(canonicalRulesetJson(f["content"])),
           "composite hash");
    expect(trust.verifyDaily(in, now, verified.floors()).floors() ==
               verified.floors(),
           "same revision idempotent");
    refuses([&] { (void)RulesetTrustService(a).verifyDaily(in, now); });
    auto collision = a;
    collision.online = a.master;
    refuses([&] { (void)RulesetTrustService(collision, true); });
    collision = a;
    collision.online.begin()->second = a.master.begin()->second;
    refuses([&] { (void)RulesetTrustService(collision, true); });
    auto wrongRole = in;
    wrongRole.metadata = sign(parseRulesetJson(in.metadata), 2);
    refuses([&] { (void)trust.verifyDaily(wrongRole, now); });
    wrongRole = in;
    wrongRole.learned = sign(parseRulesetJson(in.learned), 3);
    refuses([&] { (void)trust.verifyDaily(wrongRole, now); });
    auto floors = verified.floors();
    floors["learned"].version++;
    refuses([&] { (void)trust.verifyDaily(in, now, floors); });
    floors = verified.floors();
    floors["master"].digest = std::string(64, '0');
    refuses([&] { (void)trust.verifyDaily(in, now, floors); });
    auto bad = in;
    bad.learnedBlobs.clear();
    refuses([&] { (void)trust.verifyDaily(bad, now); });
    bad = in;
    bad.masterBlobs.begin()->second += ' ';
    refuses([&] { (void)trust.verifyDaily(bad, now); });
    bad = in;
    bad.master += ' ';
    refuses([&] { (void)trust.verifyDaily(bad, now); });
    auto mutate = [&](auto fn, bool learned) {
      auto input = in;
      auto doc = parseRulesetJson(learned ? input.learned : input.metadata);
      fn(doc);
      if (learned)
        input.learned = sign(doc, 2);
      else
        input.metadata = sign(doc, 3);
      refuses([&] { (void)trust.verifyDaily(input, now); });
    };
    mutate([](auto &doc) { doc["master"]["sha256"] = std::string(64, '0'); },
           true);
    mutate(
        [](auto &doc) {
          doc["master"]["version"] =
              doc["master"]["version"].template get<std::uint64_t>() + 1;
        },
        true);
    mutate(
        [](auto &doc) {
          doc["master"]["content_sha256"] = std::string(64, '0');
        },
        true);
    mutate(
        [](auto &doc) {
          doc["required_capabilities"] =
              RulesetJson::array({"ruleset-ports-v1"});
        },
        false);
    mutate([](auto &doc) { doc["unknown"] = 1U; }, false);
    mutate(
        [](auto &doc) {
          doc["master_version"] =
              doc["master_version"].template get<std::uint64_t>() + 1;
        },
        false);
    mutate(
        [](auto &doc) {
          doc["source_revision"] =
              doc["version"].template get<std::uint64_t>() + 1;
        },
        true);
    auto md = parseRulesetJson(in.metadata);
    auto expires = rulesetTimestamp(md["expires_at"]);
    refuses([&] { (void)trust.verifyDaily(in, expires); });
    expect(trust.verifyDaily(in, expires, verified.floors(), true).digest() ==
               verified.digest(),
           "cached metadata does not expire complete LKG immediately");
    refuses([&] {
      (void)trust.verifyDaily(in, verified.hardExpiry(), verified.floors(),
                              true);
    });
    const auto &legacy = f["legacy"];
    auto legacyContent =
        trust.verifyLegacy(bytes(legacy["document"]), blobs(legacy["blobs"]),
                           now, {"ruleset-ports-v1", "ruleset-learned-ip-v1"});
    expect(legacyContent == legacy["content"], "legacy oracle");
    refuses([&] {
      (void)trust.verifyLegacy(bytes(legacy["document"]),
                               blobs(legacy["blobs"]), now, {});
    });
    auto control = trust.verifyControl(bytes(f["stop"]), now);
    expect(control.stopped, "verified stop");
    auto resume = trust.verifyControl(bytes(f["resume"]), now, control.floor);
    expect(!resume.stopped, "explicit signed resume");
    refuses([&] {
      (void)trust.verifyControl(bytes(f["stop"]), now, resume.floor);
    });
    auto before = control.floor;
    before.version++;
    refuses([&] { (void)trust.verifyControl(bytes(f["stop"]), now, before); });
    std::cout << "ruleset trust / three authorities / complete bundles / "
                 "global floors / control PASS\n";
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
  }
}
