#include "client/RulesetTrust.h"
#include <algorithm>
#include <memory>
#include <openssl/evp.h>
#include <regex>
#include <set>
namespace devour::client {
namespace {
using J = RulesetJson;
[[noreturn]] void fail(const char *code) { throw RulesetRefusal(code); }
void exact(const J &j, const std::set<std::string> &keys) {
  if (!j.is_object() || j.size() != keys.size())
    fail("invalid_fields");
  for (const auto &k : keys)
    if (!j.contains(k))
      fail("invalid_fields");
}
std::string hex(const profile::Ed25519PublicKey &key) {
  constexpr char h[] = "0123456789abcdef";
  std::string out;
  for (auto b : key) {
    out += h[b >> 4];
    out += h[b & 15];
  }
  return out;
}
J document(std::string_view raw, std::string_view schema,
           RulesetAuthorityRole role, const RulesetBoundKeyRing &keys, std::int64_t now,
           std::int64_t lifetime, bool cached = false,
           bool canonicalRequired = false) {
  J doc = parseRulesetJson(raw);
  validateRulesetSchema(doc, schema);
  if (canonicalRequired && canonicalRulesetJson(doc) != raw)
    fail("noncanonical_release");
  auto issued = rulesetTimestamp(doc["issued_at"]),
       expires = rulesetTimestamp(doc["expires_at"]);
  if (now < 0 || now > 253402300799LL || now < issued || expires <= issued ||
      expires - issued > lifetime || (!cached && now >= expires))
    fail("ruleset_time");
  const auto &sig = doc["signature"];
  const auto &key = keys.key(role, sig["key_id"].get<std::string>());
  auto value = sig["value"].get<std::string>();
  if (value.size() != 88)
    fail("invalid_signature");
  std::array<unsigned char, 66> decoded{};
  if (EVP_DecodeBlock(decoded.data(),
                      reinterpret_cast<const unsigned char *>(value.data()),
                      88) != 66 ||
      !value.ends_with("=="))
    fail("invalid_signature");
  std::array<unsigned char, 89> encoded{};
  if (EVP_EncodeBlock(encoded.data(), decoded.data(), 64) != 88 ||
      std::string_view(reinterpret_cast<char *>(encoded.data()), 88) != value)
    fail("invalid_signature");
  auto unsignedDoc = doc;
  unsignedDoc.erase("signature");
  auto canonical = canonicalRulesetJson(unsignedDoc);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> publicKey(
      EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, key.data(),
                                  32),
      EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!publicKey || !context ||
      EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr,
                           publicKey.get()) != 1 ||
      EVP_DigestVerify(
          context.get(), decoded.data(), 64,
          reinterpret_cast<const unsigned char *>(canonical.data()),
          canonical.size()) != 1)
    fail("invalid_signature");
  return doc;
}
std::string blob(const J &d, const RulesetBlobs &blobs, std::size_t limit) {
  auto digest = d["sha256"].get<std::string>();
  auto it = blobs.find(digest);
  if (it == blobs.end() || it->second.size() > limit ||
      it->second.size() != d["size"].get<std::size_t>() ||
      rulesetSha256(it->second) != digest ||
      d["path"] != "/ruleset-assets/" + digest)
    fail("blob_integrity");
  return it->second;
}
RulesetFloor floor(const J &doc) {
  return {doc["version"].get<std::uint64_t>(),
          rulesetSha256(canonicalRulesetJson(doc))};
}
void advance(RulesetFloors &next, std::string id, const RulesetFloor &f) {
  auto it = next.find(id);
  if (it != next.end() &&
      (f.version < it->second.version ||
       (f.version == it->second.version && f.digest != it->second.digest)))
    fail("ruleset_floor_or_equivocation");
  next[std::move(id)] = f;
}
void sourceBinding(const J &d) {
  if (d["source_revision"] != d["version"] ||
      d["source_publication_version"] != d["version"] ||
      rulesetTimestamp(d["source_checked_at"]) >
          rulesetTimestamp(d["issued_at"]))
    fail("source_binding");
}
J parsedBlob(const std::string &bytes, std::size_t budget) {
  auto parsed = parseRulesetJson(bytes, budget);
  if (canonicalRulesetJson(parsed) != bytes)
    fail("noncanonical_blob");
  return parsed;
}
} // namespace
RulesetTrustService::RulesetTrustService(RulesetAuthorities a, bool synthetic)
    : RulesetTrustService(RulesetAuthorityRegistry(std::move(a)), synthetic) {}
RulesetTrustService::RulesetTrustService(RulesetAuthorityRegistry a, bool synthetic)
    : authorities_(std::move(a)), synthetic_(synthetic) {
  for (auto role : {RulesetAuthorityRole::Master, RulesetAuthorityRole::Learned, RulesetAuthorityRole::Online})
    if (authorities_.ring(role).empty()) fail("invalid_authority");
}
VerifiedRulesetBundle
RulesetTrustService::verifyDaily(const RulesetDailyInput &input,
                                 std::int64_t now, const RulesetFloors &floors,
                                 bool cached) const {
  try {
    auto meta = document(input.metadata, "ruleset-daily.schema.json", RulesetAuthorityRole::Online,
                         authorities_.ring(RulesetAuthorityRole::Online), now,
                         300, cached);
    auto master = document(input.master, "ruleset-daily.schema.json", RulesetAuthorityRole::Master,
                           authorities_.ring(RulesetAuthorityRole::Master), now,
                           2592000, false, true);
    auto learned = document(input.learned, "ruleset-daily.schema.json", RulesetAuthorityRole::Learned,
                            authorities_.ring(RulesetAuthorityRole::Learned),
                            now, 86400, false, true);
    if (master["kind"] != "devour-ruleset-static-release" ||
        learned["kind"] != "devour-ruleset-learned-release" ||
        meta["kind"] != (meta["name"] == "ru-direct"
                             ? "devour-ruleset-daily"
                             : "devour-ruleset-daily-blocked-only"))
      fail("authority_kind");
    sourceBinding(master);
    sourceBinding(learned);
    auto masterExpires = rulesetTimestamp(master["expires_at"]);
    if (masterExpires > rulesetTimestamp(master["source_checked_at"]) + 2592000)
      fail("static_source_lifetime");
    auto exported = rulesetTimestamp(learned["exported_at"]),
         latest = rulesetTimestamp(learned["latest_exported_at"]),
         expires = rulesetTimestamp(learned["expires_at"]);
    const auto &authority = master["learned_authority"];
    if (learned["source_checked_at"] != learned["exported_at"] ||
        exported > latest || latest > rulesetTimestamp(learned["issued_at"]) ||
        latest - exported >
            authority["max_export_skew_s"].get<std::int64_t>() ||
        expires - exported <= 0 ||
        expires - exported > authority["max_validity_s"].get<std::int64_t>() ||
        expires > masterExpires)
      fail("learned_lifetime_or_skew");
    std::set<std::string> authorized;
    for (auto it = authority["keys"].begin(); it != authority["keys"].end();
         ++it) {
      const auto &learnedKeys =
          authorities_.ring(RulesetAuthorityRole::Learned);
      const auto &local = learnedKeys.key(RulesetAuthorityRole::Learned, it.key());
      if (hex(local) != it.value().get<std::string>())
        fail("learned_authority_binding");
      authorized.insert(it.key());
    }
    if (!authorized.contains(learned["signature"]["key_id"].get<std::string>()))
      fail("learned_authority_binding");
    auto masterDigest = rulesetSha256(input.master),
         learnedDigest = rulesetSha256(input.learned);
    J reference = {{"sha256", masterDigest},
                   {"version", master["version"]},
                   {"content_sha256", master["content_sha256"]}};
    if (learned["master"] != reference ||
        meta["master_version"] != master["version"] ||
        meta["learned_version"] != learned["version"])
      fail("master_binding");
    RulesetBlobs docs{{masterDigest, input.master},
                      {learnedDigest, input.learned}};
    if (blob(meta["master"], docs, 65536) != input.master ||
        blob(meta["learned"], docs, 65536) != input.learned)
      fail("metadata_asset_binding");
    if (input.masterBlobs.size() != 1 || input.learnedBlobs.size() != 1)
      fail("blob_scope");
    const auto &desc = master["artifacts"][0];
    auto staticContent = validateRulesetContent(
        parsedBlob(blob(desc, input.masterBlobs, 16777216), 16777216),
        synthetic_);
    if (staticContent.contains("learned_ip") ||
        master["content_sha256"] != desc["sha256"])
      fail("static_contains_learned");
    if (!staticContent.contains("via_vpn_ports") ||
        std::find(staticContent["via_vpn_ports"].begin(),
                  staticContent["via_vpn_ports"].end(),
                  J{{"proto", "tcp"}, {"port", 9339U}}) ==
            staticContent["via_vpn_ports"].end())
      fail("required_port_missing");
    auto shard = parsedBlob(
        blob(learned["artifacts"][0], input.learnedBlobs, 2097152), 2097152);
    validateRulesetSchema(shard, "ruleset-learned-ip-shard.schema.json");
    if (shard["synthetic"] != staticContent["synthetic"] ||
        shard["exported_at"] != learned["exported_at"] ||
        shard["expires_at"] != learned["expires_at"] ||
        shard["records"].size() != learned["records"].get<std::size_t>())
      fail("learned_blob_binding");
    J times = {{"exported_at", shard["exported_at"]},
               {"expires_at", shard["expires_at"]}};
    auto learnedContent = normalizeRulesetRecords(
        shard["records"], staticContent["synthetic"].get<bool>(), times);
    J normalizedRows = J::array();
    for (auto row : learnedContent["learned_ip"]["records"]) {
      row["category"] = "blocked_via_vpn";
      normalizedRows.push_back(row);
    }
    if (canonicalRulesetJson(normalizedRows) != canonicalRulesetJson(shard["records"]))
      fail("learned_noncanonical_records");
    auto rows = rulesetContentRecords(staticContent);
    for (const auto &r : shard["records"])
      rows.push_back(r);
    auto composite = normalizeRulesetRecords(
        rows, staticContent["synthetic"].get<bool>(), times);
    auto digest = rulesetSha256(canonicalRulesetJson(composite));
    if (digest != meta["composite_sha256"].get<std::string>())
      fail("composite_digest");
    VerifiedRulesetBundle result;
    result.content_ = std::move(composite);
    result.digest_ = digest;
    result.preset_ = meta["name"].get<std::string>();
    result.floors_ = floors;
    advance(result.floors_, "master", floor(master));
    advance(result.floors_, "learned", floor(learned));
    advance(result.floors_, meta["kind"].get<std::string>(), floor(meta));
    result.issued_ = rulesetTimestamp(meta["issued_at"]);
    result.hardExpiry_ = std::min(expires, masterExpires);
    return result;
  } catch (const J::exception &) {
    fail("invalid_ruleset_document");
  }
}
VerifiedRulesetControl
RulesetTrustService::verifyControl(std::string_view raw, std::int64_t now,
                                   const RulesetFloor &previous) const {
  auto doc =
      document(raw, "ruleset-stop.schema.json", RulesetAuthorityRole::Online,
               authorities_.ring(RulesetAuthorityRole::Online), now, 300);
  if (doc["source_revision"] != doc["source_publication_version"] ||
      doc["names"] != J::array({"blocked-only", "ru-direct"}) ||
      doc["reason"] !=
          (doc["stopped"].get<bool>() ? "operator_stop" : "running"))
    fail("stop_scope");
  RulesetFloors next{{"stop", previous}};
  auto f = floor(doc);
  advance(next, "stop", f);
  VerifiedRulesetControl result;
  result.stopped = doc["stopped"].get<bool>();
  result.floor = f;
  result.issuedAt = rulesetTimestamp(doc["issued_at"]);
  result.expiresAt = rulesetTimestamp(doc["expires_at"]);
  return result;
}
RulesetJson RulesetTrustService::verifyLegacy(
    std::string_view raw, const RulesetBlobs &blobs, std::int64_t now,
    const std::vector<std::string> &caps, std::string_view name) const {
  try {
    auto probe = parseRulesetJson(raw);
    bool release = probe.value("kind", "") == "devour-ruleset-release";
    auto doc = document(
        raw, release ? "ruleset-release.schema.json" : "ruleset.schema.json",
        release ? RulesetAuthorityRole::Master : RulesetAuthorityRole::Online,
        authorities_.ring(release ? RulesetAuthorityRole::Master
                                  : RulesetAuthorityRole::Online),
        now, release ? 86400 : 300);
    if (!release && (doc["name"].get<std::string>() != name || doc["preset"].get<std::string>() != name ||
                     doc["kind"] != "devour-ruleset-" + std::string(name)))
      fail("preset_binding");
    bool synthetic = doc["synthetic"].get<bool>();
    if (synthetic && !synthetic_)
      fail("synthetic_refused");
    if (doc["ruleset_generation"] != doc["ruleset_sha256"] ||
        rulesetTimestamp(doc["content_created_at"]) >
            rulesetTimestamp(doc["source_checked_at"]) ||
        rulesetTimestamp(doc["source_checked_at"]) >
            rulesetTimestamp(doc["issued_at"]))
      fail("source_binding");
    std::vector<std::string> required;
    if (doc.contains("learned_ip"))
      required.push_back("ruleset-learned-ip-v1");
    if (doc.contains("via_vpn_ports"))
      required.push_back("ruleset-ports-v1");
    if (!required.empty() && doc["required_capabilities"].get<std::vector<std::string>>() != required)
      fail("required_capabilities");
    std::string contract =
        doc.contains("learned_ip")
            ? (doc.contains("via_vpn_ports") ? "ruleset-v1-learned-ports"
                                             : "ruleset-v1-learned")
            : (doc.contains("via_vpn_ports") ? "ruleset-v1-ports"
                                             : "ruleset-v1");
    if (doc["minimum_consumer_contract"] != contract)
      fail("minimum_consumer_contract");
    std::map<std::string, J> artifacts;
    std::map<std::string, std::set<std::string>> refs;
    J rows = J::array(), learnedRows = J::array();
    std::optional<J> times;
    std::size_t aggregate = 0, notes = 0;
    for (const auto &a : doc["artifacts"]) {
      auto digest = a["sha256"].get<std::string>(),
           format = a["format"].get<std::string>();
      if (!artifacts.emplace(digest, a).second || a["required"] != true)
        fail("artifact_duplicate");
      std::size_t budget = format == "devour-rules-learned-ip-v1" ? 2097152
                           : format == "devour-rules-own-data-v1" ? 65536
                                                                  : 4194304;
      auto parsed = parsedBlob(blob(a, blobs, budget), budget);
      if (format == "devour-rules-own-data-v1") {
        J note = {{"schema", 1U},
                  {"synthetic", synthetic},
                  {"ownership", "own-entry-routing"},
                  {"notice",
                   "Own entry routing definitions; no third-party geodata."}};
        if (canonicalRulesetJson(parsed) != canonicalRulesetJson(note) || digest != doc["own_data_artifact"].get<std::string>())
          fail("invalid_own_data");
        ++notes;
        continue;
      }
      if (format == "devour-rules-learned-ip-v1") {
        validateRulesetSchema(parsed, "ruleset-learned-ip-shard.schema.json");
        if (!doc.contains("learned_ip") || times)
          fail("invalid_learned_descriptor");
        const auto &ld = doc["learned_ip"];
        if (ld["artifacts"] != J::array({digest}) ||
            parsed["synthetic"] != synthetic ||
            parsed["records"].size() != ld["records"].get<std::size_t>() ||
            ld["exported_at"] != parsed["exported_at"] ||
            ld["expires_at"] != parsed["expires_at"] ||
            rulesetTimestamp(ld["exported_at"]) >
                rulesetTimestamp(doc["issued_at"]))
          fail("learned_binding");
        times = J{{"exported_at", parsed["exported_at"]},
                  {"expires_at", parsed["expires_at"]}};
        learnedRows = parsed["records"];
        continue;
      }
      exact(parsed, {"schema", "semantics_version", "synthetic", "records"});
      if (parsed["schema"] != 1 || parsed["semantics_version"] != 1 ||
          parsed["synthetic"] != synthetic || !parsed["records"].is_array() ||
          parsed["records"].empty())
        fail("invalid_shard");
      if (format == "devour-rule-ports-shard-v1")
        validateRulesetSchema(parsed, "ruleset-port-shard.schema.json");
      for (const auto &r : parsed["records"]) {
        auto c = r["category"].get<std::string>();
        if (r.value("match_type", "") == "learned_ip" ||
            (c == "via_vpn_ports") != (format == "devour-rule-ports-shard-v1"))
          fail("wrong_record_shard");
        rows.push_back(r);
        refs[c].insert(digest);
      }
      aggregate += a["size"].get<std::size_t>();
      if (aggregate > 16777216 || rows.size() > 200000)
        fail("content_budget");
    }
    if (notes != 1 || (doc.contains("learned_ip") && !times) || rows.empty())
      fail("incomplete_bundle");
    auto normalized = normalizeRulesetRecords(rows, synthetic);
    std::set<std::string> unique;
    for (const auto &r : rows) {
      if (!unique.insert(canonicalRulesetJson(r)).second)
        fail("duplicate_record");
      auto norm = rulesetContentRecords(
          normalizeRulesetRecords(J::array({r}), synthetic));
      if (norm.size() != 1 || norm[0] != r)
        fail("noncanonical_record");
    }
    J descriptors = doc["categories"];
    if (doc.contains("via_vpn_ports"))
      descriptors["via_vpn_ports"] = doc["via_vpn_ports"];
    for (auto it = descriptors.begin(); it != descriptors.end(); ++it) {
      auto count = it.key() == "via_vpn_ports"
                       ? normalized.value("via_vpn_ports", J::array()).size()
                       : normalized["categories"][it.key()].size();
      J expected = {{"records", count}, {"artifacts", refs[it.key()]}};
      if (it.value() != expected)
        fail("category_mismatch");
    }
    for (const auto &r : learnedRows)
      rows.push_back(r);
    auto content = normalizeRulesetRecords(rows, synthetic, times);
    if (times) {
      J normalizedLearned = J::array();
      for (auto r : content["learned_ip"]["records"]) {
        r["category"] = "blocked_via_vpn";
        normalizedLearned.push_back(r);
      }
      if (normalizedLearned != learnedRows)
        fail("noncanonical_learned_record");
      if (!(rulesetTimestamp((*times)["exported_at"]) <= now &&
            now < rulesetTimestamp((*times)["expires_at"])))
        fail("learned_expired");
    }
    if (rulesetSha256(canonicalRulesetJson(content)) != doc["ruleset_sha256"].get<std::string>())
      fail("content_digest");
    (void)RulesetEvaluator(content, synthetic_, caps);
    return content;
  } catch (const J::exception &) {
    fail("invalid_ruleset_document");
  }
}
} // namespace devour::client
