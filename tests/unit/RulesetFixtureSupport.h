#pragma once
#include "client/RulesetTrust.h"
#include <ctime>
#include <fstream>
#include <memory>
#include <openssl/evp.h>
#include <sstream>

namespace devour::tests::ruleset {
using namespace devour::client;
inline void expect(bool ok,const char* reason) { if (!ok) throw std::runtime_error(reason); }
inline std::string bytes(const RulesetJson& j) { return j.is_string()?j.get<std::string>():canonicalRulesetJson(j); }
inline RulesetJson fixture() {
    std::ifstream f(std::string(DEVOUR_W2_FIXTURE_DIR)+"/golden.json",std::ios::binary);
    expect(bool(f),"synthetic fixture missing");return RulesetJson::parse(f);
}
inline devour::profile::TrustedSigningKeys keys(const RulesetJson& j) {
    devour::profile::TrustedSigningKeys out;
    for (auto it=j.begin();it!=j.end();++it) {
        const auto s=it.value().get<std::string>();devour::profile::Ed25519PublicKey key{};
        expect(s.size()==64,"fixture key size");
        for (std::size_t i=0;i<32;++i) { unsigned n=0;std::istringstream(s.substr(i*2,2))>>std::hex>>n;key[i]=static_cast<std::uint8_t>(n); }
        out.emplace(it.key(),key);
    }
    return out;
}
inline RulesetAuthorities authorities(const RulesetJson& f) {
    RulesetAuthorities a{keys(f["keys"]["master"]),keys(f["keys"]["learned"]),keys(f["keys"]["online"]),keys(f["keys"]["release"])};
    a.onlineAliases={{"s6a",a.online},{"transport-policy",a.online},{"online-metadata-stop",a.online}};return a;
}
inline std::string sign(RulesetJson doc,unsigned char seed) {
    const auto id=doc["signature"]["key_id"];doc.erase("signature");const auto raw=canonicalRulesetJson(doc);
    std::array<unsigned char,32> material{};material.fill(seed); // Public deterministic synthetic fixture only.
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,material.data(),32),EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    std::array<unsigned char,64> sig{};std::size_t n=64;
    expect(key&&ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1&&
        EVP_DigestSign(ctx.get(),sig.data(),&n,reinterpret_cast<const unsigned char*>(raw.data()),raw.size())==1,"fixture sign");
    std::array<unsigned char,89> b64{};EVP_EncodeBlock(b64.data(),sig.data(),64);
    doc["signature"]={{"alg","ed25519"},{"canonicalization","devour-json-v1"},{"key_id",id},
        {"value",std::string(reinterpret_cast<char*>(b64.data()),88)}};return canonicalRulesetJson(doc);
}
inline std::string timestamp(std::int64_t seconds) {
    const auto t=static_cast<std::time_t>(seconds);std::tm tm{};
#ifdef _WIN32
    expect(gmtime_s(&tm,&t)==0,"fixture date");
#else
    expect(gmtime_r(&t,&tm)!=nullptr,"fixture date");
#endif
    char out[32]{};expect(std::strftime(out,sizeof(out),"%Y-%m-%dT%H:%M:%SZ",&tm)!=0,"fixture date format");return out;
}
inline RulesetDailyInput input(const RulesetJson& f) {
    const auto& d=f["daily"];return {bytes(d["metadata"]),bytes(d["master"]),bytes(d["learned"]),
        d["master_blobs"].get<RulesetBlobs>(),d["learned_blobs"].get<RulesetBlobs>()};
}
inline RulesetJson descriptor(const std::string& raw) {
    const auto h=rulesetSha256(raw);return {{"sha256",h},{"size",raw.size()},{"path","/ruleset-assets/"+h}};
}
// Re-sign a complete synthetic pair whose earliest export starts at now.
inline RulesetDailyInput fullDay(const RulesetJson& f) {
    auto in=input(f);const auto now=f["now"].get<std::int64_t>();
    auto learned=parseRulesetJson(in.learned),shard=parseRulesetJson(in.learnedBlobs.begin()->second,2097152);
    shard["exported_at"]=timestamp(now);shard["expires_at"]=timestamp(now+86400);
    const auto raw=canonicalRulesetJson(shard);const auto h=rulesetSha256(raw);in.learnedBlobs={{h,raw}};
    learned["exported_at"]=timestamp(now);learned["latest_exported_at"]=timestamp(now);
    learned["source_checked_at"]=timestamp(now);learned["issued_at"]=timestamp(now);learned["expires_at"]=timestamp(now+86400);
    // Daily artifacts have exactly sha256/size/path/format/required.
    auto a=learned["artifacts"][0];a["sha256"]=h;a["size"]=raw.size();a["path"]="/ruleset-assets/"+h;learned["artifacts"]=RulesetJson::array({a});
    in.learned=sign(learned,2);
    auto staticContent=parseRulesetJson(in.masterBlobs.begin()->second,16777216);
    auto rows=rulesetContentRecords(staticContent);for(const auto& r:shard["records"])rows.push_back(r);
    const auto composite=normalizeRulesetRecords(rows,true,RulesetJson{{"exported_at",shard["exported_at"]},{"expires_at",shard["expires_at"]}});
    auto meta=parseRulesetJson(in.metadata);meta["learned"]=descriptor(in.learned);
    meta["composite_sha256"]=rulesetSha256(canonicalRulesetJson(composite));
    // Released P2h delivery uses learned source counters, independently of the
    // online wrapper/lease version. This is intentionally NOT source==wrapper.
    meta["source_revision"]=learned["version"];meta["source_publication_version"]=learned["version"];
    in.metadata=sign(meta,3);return in;
}
inline std::string control(const RulesetJson& f,bool stopped,std::uint64_t version,std::int64_t now) {
    auto doc=f[stopped?"stop":"resume"];doc["version"]=version;doc["source_revision"]=version;doc["source_publication_version"]=version;
    doc["issued_at"]=timestamp(now);doc["expires_at"]=timestamp(now+300);
    return sign(doc,3);
}
} // namespace devour::tests::ruleset
