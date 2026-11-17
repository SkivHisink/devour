#include "client/OwnLocalNetwork.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <netioapi.h>
#include <dpapi.h>
#include "agent/windows/WindowsPrivateReceipt.h"
#endif

#include "client/ClientEncoding.h"
#include "client/LocalNetworkApi.h"
#include "client/LocalNetworkInvite.h"
#include "client/NativeWireGuardImport.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QTcpSocket>
#include <QUuid>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <set>
#include <stdexcept>

namespace devour::client {
namespace {
using Json = nlohmann::json;
constexpr std::size_t MaximumBody = 256U * 1024U;
std::string uuid() { return QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(); }
std::int64_t unixNow() { return QDateTime::currentSecsSinceEpoch(); }
bool visibleToken(const std::string& value)
{return value.size()>=32U && value.size()<=4096U && std::ranges::all_of(value,[](unsigned char c){return c>=0x21U && c<=0x7eU;});}
std::string origin(const OwnLocalNetworkBinding& binding)
{ return "http://" + binding.metadata.controlIpv4 + ":8462"; }
std::string bytesText(const profile::SecretBytes& bytes)
{ return {reinterpret_cast<const char*>(bytes.bytes().data()), bytes.size()}; }
profile::SecretBytes secret(const std::string& text)
{ return profile::SecretBytes({text.begin(), text.end()}); }

Json parse(const std::string& text)
{
    if (text.empty() || text.size() > MaximumBody) throw std::invalid_argument("response");
    std::vector<std::set<std::string>> keys;
    return Json::parse(text, [&](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 32) throw std::invalid_argument("depth");
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        else if (event == Json::parse_event_t::object_end) keys.pop_back();
        else if (event == Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
            throw std::invalid_argument("duplicate");
        return true;
    });
}
bool metadataMatches(const Json& json, const OwnLocalNetworkBinding& binding)
{
    const auto publicKey = QByteArray(reinterpret_cast<const char*>(binding.metadata.serverPublicKey.data()), 32).toBase64();
    return json.at("schema") == 1 && json.at("deployment_id") == binding.metadata.deploymentId &&
        json.at("entry_code") == binding.metadata.entryCode && json.at("control_ipv4") == binding.metadata.controlIpv4 &&
        json.at("control_port") == 8462 && json.at("server_public_key") == publicKey.toStdString();
}
bool validIdentity(const OwnLocalNetworkIdentity& identity)
{
    if (identity.privateKey.size() != 32U || (!identity.deviceId.empty() &&
        !profile::storage::isCanonicalUuid(identity.deviceId))) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,
        nullptr, identity.privateKey.bytes().data(), identity.privateKey.size()), EVP_PKEY_free);
    DevicePublicKey observed{}; std::size_t size=observed.size();
    return key && EVP_PKEY_get_raw_public_key(key.get(), observed.data(), &size)==1 && size==32U && observed==identity.publicKey;
}
std::string proof(const OwnLocalNetworkBinding& binding, const OwnLocalNetworkIdentity& identity,
    const std::string& method, const std::string& path, std::int64_t now,
    const std::string& nonce = {}, const profile::SecretBytes* token = nullptr)
{
    // The sole cleartext proof target is the typed own WG tunnel control
    // address. This does not relax the operator's HTTPS-only proof factory.
    Json header{{"typ","dpop+jwt"},{"alg","EdDSA"},{"jwk",{{"kty","OKP"},{"crv","Ed25519"},{"x",base64UrlEncode(identity.publicKey)}}}};
    Json claims{{"htm",method},{"htu",origin(binding)+path},{"iat",now},{"jti",uuid()}};
    if (!nonce.empty()) claims["nonce"]=nonce;
    if (token) { const auto hash=profile::sha256(bytesText(*token)); if (!hash) return {}; claims["ath"]=base64UrlEncode(*hash); }
    const auto encode=[](const std::string& value) { return base64UrlEncode(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()),value.size())); };
    const auto input=encode(header.dump())+"."+encode(claims.dump());
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,
        nullptr,identity.privateKey.bytes().data(),identity.privateKey.size()),EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    std::array<std::uint8_t,64> signature{}; std::size_t size=signature.size();
    if (!key || !context || EVP_DigestSignInit(context.get(),nullptr,nullptr,nullptr,key.get())!=1 ||
        EVP_DigestSign(context.get(),signature.data(),&size,reinterpret_cast<const unsigned char*>(input.data()),input.size())!=1 || size!=64U) return {};
    return input+"."+base64UrlEncode(signature);
}

bool nativeRouteProof(const OwnLocalNetworkBinding& binding,const agent::LocalAgentTunnelRoute& route)
{
#ifdef _WIN32
    const QHostAddress destination(QString::fromStdString(binding.metadata.controlIpv4));
    const QHostAddress source(QString::fromStdString(binding.metadata.sourceIpv4));
    if (destination.protocol()!=QAbstractSocket::IPv4Protocol || source.protocol()!=QAbstractSocket::IPv4Protocol) return false;
    NET_LUID luid{}; luid.Value=route.interfaceId;
    NET_IFINDEX index=0;
    if (ConvertInterfaceLuidToIndex(&luid,&index)!=NO_ERROR || index==0) return false;
    const auto adapter=QNetworkInterface::interfaceFromIndex(static_cast<int>(index));
    if (!adapter.isValid() || !adapter.flags().testFlag(QNetworkInterface::IsUp) || adapter.flags().testFlag(QNetworkInterface::IsLoopBack) ||
        std::ranges::none_of(adapter.addressEntries(),[&](const auto& row) {return row.ip()==source;})) return false;
    SOCKADDR_INET to{}; to.Ipv4.sin_family=AF_INET; to.Ipv4.sin_addr.s_addr=htonl(destination.toIPv4Address());
    SOCKADDR_INET from{}; from.Ipv4.sin_family=AF_INET; from.Ipv4.sin_addr.s_addr=htonl(source.toIPv4Address());
    MIB_IPFORWARD_ROW2 best{}; SOCKADDR_INET selected{};
    // Unconstrained lookup must agree too: a physical-LAN host route or a
    // replaced adapter cannot be hidden by only asking a constrained lookup.
    return GetBestRoute2(nullptr,0,&from,&to,0,&best,&selected)==NO_ERROR &&
        best.InterfaceLuid.Value==route.interfaceId && best.InterfaceIndex==index &&
        best.DestinationPrefix.PrefixLength==32 && best.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr==to.Ipv4.sin_addr.s_addr &&
        selected.Ipv4.sin_addr.s_addr==from.Ipv4.sin_addr.s_addr && best.NextHop.Ipv4.sin_addr.s_addr==0 && !best.Loopback;
#else
    (void)binding; (void)route; return false;
#endif
}

OwnLocalNetworkHttpReply nativeSend(const OwnLocalNetworkBinding& binding,
    const agent::LocalAgentTunnelRoute& route,const OwnLocalNetworkHttpRequest& request,std::stop_token stop)
{
#ifdef _WIN32
    if (!nativeRouteProof(binding,route) || stop.stop_requested()) return {};
    QTcpSocket socket; socket.setProxy(QNetworkProxy::NoProxy); socket.setReadBufferSize(static_cast<qint64>(MaximumBody+16384U));
    const QHostAddress source(QString::fromStdString(binding.metadata.sourceIpv4));
    if (!socket.bind(source,0,QAbstractSocket::DontShareAddress)) return {};
    NET_LUID luid{}; luid.Value=route.interfaceId; NET_IFINDEX index=0;
    if (ConvertInterfaceLuidToIndex(&luid,&index)!=NO_ERROR || index==0) return {};
    const DWORD option=htonl(index); DWORD observed=0; int size=sizeof(observed);
    if (setsockopt(static_cast<SOCKET>(socket.socketDescriptor()),IPPROTO_IP,IP_UNICAST_IF,
            reinterpret_cast<const char*>(&option),sizeof(option))!=0 ||
        getsockopt(static_cast<SOCKET>(socket.socketDescriptor()),IPPROTO_IP,IP_UNICAST_IF,
            reinterpret_cast<char*>(&observed),&size)!=0 || observed!=index || !nativeRouteProof(binding,route)) return {};
    QElapsedTimer deadline; deadline.start();
    socket.connectToHost(QHostAddress(QString::fromStdString(binding.metadata.controlIpv4)),8462);
    while (socket.state()!=QAbstractSocket::ConnectedState && deadline.elapsed()<8000 && !stop.stop_requested()) {
        if (!socket.waitForConnected(50) && socket.state()==QAbstractSocket::UnconnectedState) return {};
    }
    if (socket.state()!=QAbstractSocket::ConnectedState || stop.stop_requested() || !nativeRouteProof(binding,route)) return {};
    QByteArray wire=QByteArray::fromStdString(request.method+" "+request.path+" HTTP/1.1\r\nHost: "+binding.metadata.controlIpv4+":8462\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json\r\n");
    if (!request.proof.empty()) wire+="DPoP: "+QByteArray::fromStdString(request.proof)+"\r\n";
    if (!request.token.empty()) wire+="Authorization: DPoP "+QByteArray::fromStdString(request.token)+"\r\n";
    if (!request.idempotencyKey.empty()) wire+="Idempotency-Key: "+QByteArray::fromStdString(request.idempotencyKey)+"\r\n";
    wire+="Content-Length: "+QByteArray::number(request.body.size())+"\r\n\r\n"+QByteArray::fromStdString(request.body);
    if (socket.write(wire)!=wire.size()) {wire.fill('\0');return {};}
    wire.fill('\0');
    QByteArray reply;
    while (deadline.elapsed()<8000 && !stop.stop_requested()) {
        socket.waitForReadyRead(50); reply+=socket.readAll();
        if (reply.size()>static_cast<qsizetype>(MaximumBody+16384U)) {reply.fill('\0');return {};}
        if (socket.state()==QAbstractSocket::UnconnectedState) break;
    }
    if (stop.stop_requested() || deadline.elapsed()>=8000 || !nativeRouteProof(binding,route)) {reply.fill('\0');return {};}
    const auto split=reply.indexOf("\r\n\r\n");
    if (split<0 || split>16384) return {};
    const auto lines=reply.left(split).split('\n');
    if (lines.isEmpty()) return {};
    const auto statusLine=lines[0].trimmed().split(' ');
    if (statusLine.size()<2 || (statusLine[0]!="HTTP/1.0" && statusLine[0]!="HTTP/1.1")) return {};
    bool ok=false; const auto status=statusLine[1].toUInt(&ok);
    qint64 length=-1; bool lengthSeen=false;
    for (qsizetype i=1;i<lines.size();++i) {
        const auto header=lines[i].trimmed(); const auto colon=header.indexOf(':');
        if (colon<1) return {};
        const auto key=header.left(colon).toLower();
        if (key=="location" || key=="transfer-encoding") return {};
        if (key=="content-length") { if (lengthSeen) return {}; lengthSeen=true; bool valid=false; length=header.mid(colon+1).trimmed().toLongLong(&valid); if (!valid) return {}; }
    }
    auto body=reply.mid(split+4);
    if (!ok || status<200 || (status>=300 && status<400) || !lengthSeen || length<0 ||
        length>static_cast<qint64>(MaximumBody) || body.size()!=length) return {};
    OwnLocalNetworkHttpReply result{status,body.toStdString()}; reply.fill('\0');body.fill('\0');return result;
#else
    (void)binding;(void)route;(void)request;(void)stop;return {};
#endif
}

std::filesystem::path identityPath(const std::filesystem::path& root,const OwnLocalNetworkBinding& binding)
{
    const auto peer=base64UrlEncode(binding.metadata.peerPublicKey);
    return root / binding.metadata.deploymentId / (peer+".dpapi");
}
std::shared_ptr<void> identityLock(const std::filesystem::path& root,const OwnLocalNetworkBinding& binding)
{
#ifdef _WIN32
    if(root.empty() || !root.is_absolute()) return {};
    const auto parent=identityPath(root,binding).parent_path();
    auto hold=agent::holdWindowsCurrentUserStoragePath(parent);if(!hold) return {};
    std::error_code error;std::filesystem::create_directories(parent,error);if(error) return {};
    auto path=identityPath(root,binding);path.replace_extension(".lock");
    hold=agent::holdWindowsCurrentUserStoragePath(path);if(!hold) return {};
    const auto handle=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL,0,nullptr,OPEN_ALWAYS,
        FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(handle==INVALID_HANDLE_VALUE) return {};
    if(!agent::windowsCurrentUserStateHandleOwned(handle,false)) {CloseHandle(handle);return {};}
    return std::shared_ptr<void>(handle,[hold](void* value){CloseHandle(value);});
#else
    (void)root;(void)binding;return {};
#endif
}
OwnLocalNetworkIdentityLoad loadIdentity(const std::filesystem::path& root,const OwnLocalNetworkBinding& binding)
{
#ifdef _WIN32
    const auto path=identityPath(root,binding); const auto hold=agent::holdWindowsCurrentUserStoragePath(path);
    if (!hold) return {};
    auto bytes=profile::storage::readFileBounded(path,16384U);
    if (bytes.error==profile::storage::BoundedReadError::NotFound) return {.missing=true};
    if (!bytes.loaded() || bytes.bytes.empty()) return {};
    DATA_BLOB input{static_cast<DWORD>(bytes.bytes.size()),bytes.bytes.data()}, output{};
    auto entropyText=binding.metadata.deploymentId+":"+base64UrlEncode(binding.metadata.peerPublicKey);
    DATA_BLOB entropy{static_cast<DWORD>(entropyText.size()),reinterpret_cast<BYTE*>(entropyText.data())};
    if (!CryptUnprotectData(&input,nullptr,&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output)) return {};
    std::vector<std::uint8_t> plaintext(output.pbData,output.pbData+output.cbData); SecureZeroMemory(output.pbData,output.cbData);LocalFree(output.pbData);
    profile::SecretBytes guarded(std::move(plaintext));
    auto json=Json::from_cbor(guarded.bytes());
    if (json.at("schema")!=1 || json.at("deployment")!=binding.metadata.deploymentId || json.at("peer")!=base64UrlEncode(binding.metadata.peerPublicKey)) return {};
    const auto& pub=json.at("public").get_binary(); auto& priv=json.at("private").get_binary();
    if (pub.size()!=32U || priv.size()!=32U) return {};
    OwnLocalNetworkIdentity result;std::copy(pub.begin(),pub.end(),result.publicKey.begin());
    result.privateKey=profile::SecretBytes({priv.begin(),priv.end()});result.deviceId=json.at("device").get<std::string>();
    profile::secureWipe(priv);
    return validIdentity(result) ? OwnLocalNetworkIdentityLoad{.identity=std::move(result)} : OwnLocalNetworkIdentityLoad{};
#else
    (void)root;(void)binding;return {};
#endif
}
bool saveIdentity(const std::filesystem::path& root,const OwnLocalNetworkBinding& binding,const OwnLocalNetworkIdentity& identity)
{
#ifdef _WIN32
    if (root.empty() || !root.is_absolute() || !validIdentity(identity)) return false;
    const auto path=identityPath(root,binding);auto hold=agent::holdWindowsCurrentUserStoragePath(path.parent_path());if (!hold) return false;
    std::error_code error;std::filesystem::create_directories(path.parent_path(),error);if (error) return false;
    // This operation replaces an existing identity after enrollment as well
    // as creating its first record. Keep the canonical root/parents pinned,
    // but release the separately validated old leaf before atomic replacement.
    const auto target=agent::admitWindowsStateStoragePath(path,agent::WindowsStateStorageUse::AtomicReplace);
    if (target.route!=agent::WindowsStateStorageRoute::CurrentUser || !target.held) return false;
    Json json{{"schema",1},{"deployment",binding.metadata.deploymentId},{"peer",base64UrlEncode(binding.metadata.peerPublicKey)},
        {"public",Json::binary({identity.publicKey.begin(),identity.publicKey.end()})},
        {"private",Json::binary({identity.privateKey.bytes().begin(),identity.privateKey.bytes().end()})},{"device",identity.deviceId}};
    profile::SecretBytes encoded(Json::to_cbor(json));
    profile::secureWipe(json.at("private").get_binary());
    DATA_BLOB input{static_cast<DWORD>(encoded.size()),const_cast<BYTE*>(encoded.bytes().data())},output{};
    auto entropyText=binding.metadata.deploymentId+":"+base64UrlEncode(binding.metadata.peerPublicKey);
    DATA_BLOB entropy{static_cast<DWORD>(entropyText.size()),reinterpret_cast<BYTE*>(entropyText.data())};
    if (!CryptProtectData(&input,L"Devour own LAN signing identity",&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output)) return false;
    const auto status=profile::storage::atomicWriteFile(path,std::span<const std::uint8_t>(output.pbData,output.cbData));
    SecureZeroMemory(output.pbData,output.cbData);LocalFree(output.pbData);
    return status==profile::storage::AtomicWriteError::None;
#else
    (void)root;(void)binding;(void)identity;return false;
#endif
}
ClientApiError errorFor(const OwnLocalNetworkHttpReply& response)
{
    try {
        const auto code=parse(response.body).value("code",std::string{});
        if (code=="local_network_invite_invalid") return ClientApiError::LocalNetworkInviteInvalid;
        if (code=="local_network_owner_required") return ClientApiError::LocalNetworkOwnerRequired;
        if (code=="local_network_owner_must_close") return ClientApiError::LocalNetworkOwnerMustClose;
        if (code=="local_network_membership_exists") return ClientApiError::LocalNetworkMembershipExists;
        if (code=="local_network_full" || code=="local_network_member_limit") return ClientApiError::LocalNetworkFull;
        if (code=="local_network_route_limit") return ClientApiError::LocalNetworkRouteLimit;
        if (code=="local_network_owned_room_limit") return ClientApiError::LocalNetworkOwnedRoomLimit;
        if (code=="local_network_saved_membership_limit") return ClientApiError::LocalNetworkSavedMembershipLimit;
        if (code=="local_network_member_required") return ClientApiError::LocalNetworkOwnerRequired;
        if (code=="local_network_entry_unavailable") return ClientApiError::NoRoutes;
        if (code=="local_network_premium_required") return ClientApiError::LocalNetworkPremiumRequired;
        if (code=="local_network_invite_unavailable") return ClientApiError::LocalNetworkInviteInvalid;
    } catch (...) {}
    return response.status==401 ? ClientApiError::Unauthorized : response.status==429 ? ClientApiError::RateLimited :
        response.status>=500 ? ClientApiError::ServerUnavailable : response.status==0 ? ClientApiError::TransportFailure : ClientApiError::InvalidResponse;
}
} // namespace

OwnLocalNetworkClient::OwnLocalNetworkClient(OwnLocalNetworkBinding binding,OwnLocalNetworkOptions options)
    :binding_(std::move(binding)),options_(std::move(options))
{
    if (!options_.now) options_.now=unixNow;
    if (!options_.routeProof) options_.routeProof=nativeRouteProof;
    if (!options_.send) options_.send=nativeSend;
    if (!options_.load) options_.load=[root=options_.storageRoot](const auto& value) {return loadIdentity(root,value);};
    if (!options_.save) options_.save=[root=options_.storageRoot](const auto& value,const auto& identity) {return saveIdentity(root,value,identity);};
}
bool OwnLocalNetworkClient::runStorageMutation(const std::function<void()>& mutation)
{
    if (!options_.storageMutationAdmission) {mutation();return true;}
    bool invoked=false;
    try {
        const auto admitted=options_.storageMutationAdmission([&] {
            if (invoked) return;
            invoked=true;
            mutation();
        });
        if (admitted && invoked) return true;
    } catch (...) {}
    storageError_=OwnLocalNetworkStorageError::WriteAdmissionDenied;
    return false;
}
bool OwnLocalNetworkClient::saveStorageIdentity(const OwnLocalNetworkIdentity& identity)
{
    bool saved=false;
    return runStorageMutation([&] {saved=options_.save(binding_,identity);}) && saved;
}
OwnLocalNetworkHttpReply OwnLocalNetworkClient::request(OwnLocalNetworkHttpRequest request,std::stop_token stop)
{
    const auto erase=[&] { if (!request.token.empty()) profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(request.token.data()),request.token.size())); };
    if (stop.stop_requested() || !options_.agentFactory) {erase();return {};}
    auto client=options_.agentFactory();if (!client) {erase();return {};}
    const auto route=client->tunnelRoute();
    if (!route.succeeded() || route.route->selection!=binding_.selection || route.route->interfaceId==0U ||
        std::ranges::find(route.route->sourceAddresses,binding_.metadata.sourceIpv4)==route.route->sourceAddresses.end() ||
        !options_.routeProof(binding_,*route.route) || stop.stop_requested()) {erase();return {};}
    auto result=options_.send(binding_,*route.route,request,stop);erase();return result;
}
bool OwnLocalNetworkClient::enroll(std::stop_token stop)
{
    if (!identity_) {
        // Test storage owns its concurrency contract. Production pins an
        // exclusive current-user file handle before first-use key creation.
        if (!options_.storageRoot.empty() && !storageLock_) {
            if (!runStorageMutation([&] {storageLock_=identityLock(options_.storageRoot,binding_);}) || !storageLock_)
                return false;
        }
        auto loaded=options_.load(binding_);
        if (loaded.identity) {if (!validIdentity(*loaded.identity)) return false;identity_=std::move(loaded.identity);}
        else if (loaded.missing) {
            auto generated=generateDeviceIdentity();if (!generated.generated()) return false;
            OwnLocalNetworkIdentity fresh{generated.identity->signingPublicKey,std::move(generated.identity->signingPrivateKey),{}};
            if (!saveStorageIdentity(fresh)) return false;identity_=std::move(fresh);
        } else return false;
    }
    const auto displayName=binding_.label.empty()?std::string("Devour device"):
        QString::fromStdString(binding_.label).left(64).toUtf8().toStdString();
    const auto challenge=request({"POST","/v1/self-hosted/challenge",Json{{"signing_jwk_x",base64UrlEncode(identity_->publicKey)},
        {"display_name",displayName}}.dump()},stop);
    if (challenge.status!=200) return false;
    const auto document=parse(challenge.body);if (!metadataMatches(document,binding_)) return false;
    const auto challengeId=document.at("challenge_id").get<std::string>();const auto nonce=document.at("nonce").get<std::string>();
    const auto expires=document.at("expires_at").get<std::int64_t>();const auto now=options_.now();
    if (!profile::storage::isCanonicalUuid(challengeId) || nonce.size()!=43U || expires<=now || expires>now+120) return false;
    const auto signedProof=proof(binding_,*identity_,"POST","/v1/self-hosted/enroll",now,nonce);
    if (signedProof.empty()) return false;
    auto enrolled=request({"POST","/v1/self-hosted/enroll",Json{{"challenge_id",challengeId}}.dump(),signedProof},stop);
    if (enrolled.status!=200) return false;
    auto response=parse(enrolled.body);if (!metadataMatches(response,binding_)) return false;
    const auto device=response.at("device_id").get<std::string>();auto token=response.at("access_token").get<std::string>();
    const auto expiration=response.at("access_expires_at").get<std::int64_t>();
    if (!profile::storage::isCanonicalUuid(device) || (!identity_->deviceId.empty() && identity_->deviceId!=device) ||
        !visibleToken(token) || expiration<=options_.now() || expiration>options_.now()+330 ||
        response.at("credential_generation")!=1) return false;
    identity_->deviceId=device;if (!saveStorageIdentity(*identity_)) return false;
    token_=secret(token);serverTokenExpiresAt_=expiration;tokenExpiresAt_=std::min(expiration,options_.now()+300);
    profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(token.data()),token.size()));
    profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(enrolled.body.data()),enrolled.body.size()));
    return true;
}
OwnLocalNetworkResult OwnLocalNetworkClient::execute(LocalNetworkCommand command,std::stop_token stop) noexcept
{
    storageError_=OwnLocalNetworkStorageError::None;
    bool mutationApplied=false;
    const auto failure=[&](ClientApiError error)->OwnLocalNetworkResult {
        if (mutationApplied) return {.snapshot={.value=LocalNetworks{.available=true,.refreshRequired=true},.error=error},.storageError=storageError_};
        return {.snapshot={.error=error},.storageError=storageError_};
    };
    try {
        if (stop.stop_requested()) return {.snapshot={.error=ClientApiError::Cancelled}};
        if (!isValidSelfHostedLocalNetworkMetadata(binding_.metadata) || binding_.selection.profileId!=binding_.metadata.deploymentId ||
            binding_.metadata.controlPort!=8462 || !isCanonicalSelfHostedId(binding_.selection.candidateId) ||
            (!command.idempotencyKey.empty() && !profile::storage::isCanonicalUuid(command.idempotencyKey))) return {.snapshot={.error=ClientApiError::InvalidRequest}};
        if (tokenExpiresAt_<=options_.now()+10 && !enroll(stop)) return failure(stop.stop_requested()?ClientApiError::Cancelled:ClientApiError::Unauthorized);
        command.audience=identity_->deviceId;
        if (command.action==LocalNetworkAction::Create) command.entryCode=binding_.metadata.entryCode;
        if (command.action==LocalNetworkAction::Join) {auto invite=parseLocalNetworkInvite(command.invite);
            if (!invite.parsed() || invite.invite->deploymentId!=binding_.metadata.deploymentId || invite.invite->entryCode!=binding_.metadata.entryCode)
                return {.snapshot={.error=ClientApiError::LocalNetworkInviteInvalid}};}
        const auto path=localNetworkRequestPath(command);const auto body=localNetworkRequestBody(command);
        if (!path || !body) return {.snapshot={.error=ClientApiError::InvalidRequest}};
        const std::string method=command.action==LocalNetworkAction::Refresh?"GET":"POST";
        const auto signedProof=proof(binding_,*identity_,method,*path,options_.now(),{},&token_);
        if (signedProof.empty()) return {.snapshot={.error=ClientApiError::InvalidDpopProof}};
        auto response=request({method,*path,*body,signedProof,bytesText(token_),command.idempotencyKey},stop);
        if (response.status!=200 && response.status!=201) return {.snapshot={.error=errorFor(response)}};
        mutationApplied=command.action!=LocalNetworkAction::Refresh;
        struct AuthenticatedRoster {LocalNetworks roster;std::int64_t expiry;};
        const auto authenticatedRoster=[&](const OwnLocalNetworkHttpReply& reply)->std::optional<AuthenticatedRoster> {
            const auto document=parse(reply.body);
            if (!metadataMatches(document,binding_) || document.at("device_id")!=identity_->deviceId) return {};
            const auto serverExpiry=document.at("roster_expires_at").get<std::int64_t>();const auto now=options_.now();
            if (serverExpiry<=now || serverExpiry>now+90 || serverExpiry>serverTokenExpiresAt_) return {};
            auto roster=parseLocalNetworksDocument(reply.body);if (!roster) return {};
            if (!roster->invite.empty()) {
                const auto invite=parseLocalNetworkInvite(roster->invite);
                if (!invite.parsed() || !localNetworkInviteMatchesAudience(*invite.invite,
                    binding_.metadata.deploymentId,binding_.metadata.entryCode)) return {};
            }
            for (const auto& network:roster->networks) {
                if (network.entryCode!=binding_.metadata.entryCode ||
                    std::ranges::none_of(network.members,[&](const auto& member){return member.deviceId==identity_->deviceId;})) return {};
            }
            return AuthenticatedRoster{std::move(*roster),std::min({serverExpiry,now+60,tokenExpiresAt_})};
        };
        auto authenticated=authenticatedRoster(response);
        if (!authenticated) return failure(ClientApiError::InvalidResponse);
        if (command.action!=LocalNetworkAction::Refresh) {
            // Mutation responses contain only the changed room (or no rooms).
            // Routes must always come from a fresh, complete authenticated GET.
            auto transientInvite=std::move(authenticated->roster.invite);
            if (stop.stop_requested()) return failure(ClientApiError::Cancelled);
            const std::string refreshPath="/v1/local-networks";
            const auto refreshProof=proof(binding_,*identity_,"GET",refreshPath,options_.now(),{},&token_);
            if (refreshProof.empty()) return failure(ClientApiError::InvalidDpopProof);
            response=request({"GET",refreshPath,{},refreshProof,bytesText(token_),{}},stop);
            if (response.status!=200) return failure(stop.stop_requested()?ClientApiError::Cancelled:errorFor(response));
            authenticated=authenticatedRoster(response);
            if (!authenticated) return failure(ClientApiError::InvalidResponse);
            authenticated->roster.invite=std::move(transientInvite);
        }
        auto& roster=authenticated->roster;
        if (!roster.invite.empty()) {
            const auto invite=parseLocalNetworkInvite(roster.invite);
            if (!invite.parsed() || std::ranges::none_of(roster.networks,[&](const auto& network) {
                return network.id==invite.invite->networkId && network.ownerDeviceId==identity_->deviceId;
            })) return failure(ClientApiError::InvalidResponse);
        }
        std::set<std::string> addresses;
        for (const auto& network:roster.networks) {
            const auto actor=std::ranges::find(network.members,identity_->deviceId,&LocalNetworkMember::deviceId);
            if (!network.active || actor==network.members.end() || !actor->active) continue;
            for (const auto& member:network.members) if (member.active && member.availableOnEntry && member.deviceId!=identity_->deviceId)
                for (const auto& address:member.tunnelAddresses)
                if (address!=binding_.metadata.sourceIpv4 && address!=binding_.metadata.controlIpv4) addresses.insert(address);
        }
        // The mandatory own-server control /32 occupies the final wire-format
        // slot: at most 31 remote addresses plus that control address = 32.
        if (addresses.size()>31U) return failure(ClientApiError::InvalidResponse);
        return {.snapshot={.value=std::move(roster)},.deviceId=identity_->deviceId,.memberAddresses={addresses.begin(),addresses.end()},.rosterExpiresAt=authenticated->expiry};
    } catch (...) {return failure(ClientApiError::InvalidResponse);}
}
} // namespace devour::client
