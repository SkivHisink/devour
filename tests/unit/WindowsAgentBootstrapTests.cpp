#include "agent/windows/WindowsAgentBootstrap.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <iostream>
#include <stdexcept>
#include <algorithm>
using namespace devour::agent;
void require(bool v,const char* m){if(!v)throw std::runtime_error(m);}
void privateWriterOrphanAndSharingRetryRegression(){
    constexpr std::wstring_view leaf=L"update-operation-v1.dpapi";
    require(isWindowsPrivateWriterTemporary(L"update-operation-v1.dpapi.{A6E05E42-1D39-4AE2-84C1-21CF48C853A0}.tmp",leaf),
        "real protected atomic writer GUID orphan was rejected");
    require(isWindowsPrivateWriterTemporary(L"update-operation-v1.dpapi.tmp.1234.5",leaf),"old writer orphan was rejected");
    for(const auto* name:{L"update-operation-v1.dpapi.tmp.12.bad",L"update-operation-v1.dpapi.tmp.12.5.extra",
        L"update-operation-v1.dpapi.{A6E05E42-1D39-4AE2-84C1-21CF48C853AZ}.tmp",
        L"other.dpapi.{A6E05E42-1D39-4AE2-84C1-21CF48C853A0}.tmp"})
        require(!isWindowsPrivateWriterTemporary(name,leaf),"foreign/malformed temporary was forgiven");
    unsigned calls{},waits{},delays{};
    require(retryWindowsStateFileOperation([&]()->std::uint32_t{return ++calls<3U?ERROR_SHARING_VIOLATION:ERROR_SUCCESS;},
        [&](std::uint32_t delay){++waits;delays+=delay;})&&calls==3U&&waits==2U&&delays==75U,
        "transient scanner contention was not retried within the budget");
    calls=waits=delays=0U;
    require(!retryWindowsStateFileOperation([&]()->std::uint32_t{++calls;return ERROR_LOCK_VIOLATION;},
        [&](std::uint32_t delay){++waits;delays+=delay;})&&calls==4U&&waits==3U&&delays==175U&&GetLastError()==ERROR_LOCK_VIOLATION,
        "permanent contention escaped the four-attempt budget or lost its Win32 reason");
    calls=waits=0U;
    require(!retryWindowsStateFileOperation([&]()->std::uint32_t{++calls;return ERROR_ACCESS_DENIED;},
        [&](std::uint32_t){++waits;})&&calls==1U&&waits==0U,"security refusal was retried or accepted");
}
void historicalUserScopeCannotStopHealthyUserRegression(){
    const std::string a="S-1-5-21-1111111111-2222222222-3333333333-1001";
    const std::string b="S-1-5-21-1111111111-2222222222-3333333333-1002";
    WindowsClientUserPolicy policy;policy.legacySid=b;policy.knownSids={a,b};policy.allowedSids={a};
    unsigned aLoads{},bLoads{};bool repaired=false;
    const auto scope=[](const std::string& sid){
        auto identity=std::make_shared<AgentEncryptionIdentityMaterial>();identity->identity.keyId=sid;
        return std::make_shared<const WindowsClientUserScope>(WindowsClientUserScope{
            .scopeDigest=windowsUserScopeDigest(sid),.principalDigest=windowsUserPrincipalDigest(sid),.identity=identity});
    };
    const auto healthy=scope(a);
    WindowsClientUserScopeRouter router(L"C:\\synthetic-private-scope-test",[&]{return std::optional{policy};},
        [&](const auto&,const auto& sid)->std::shared_ptr<const WindowsClientUserScope>{
            if(sid==a){++aLoads;return healthy;}++bLoads;
            if(!repaired)throw std::runtime_error("historical protected journal unavailable");return scope(b);
        });
    require(router.initialize()&&aLoads==1U&&bLoads==0U,"removed historical user was touched during initialization");
    require(router.startupScope({})==healthy,"removed installer SID blocked clean unowned startup");
    require(!router.startupScope(windowsUserPrincipalDigest(b))&&bLoads==1U,
        "invalid exact durable owner silently fell back to another user");
    policy.allowedSids.push_back(b);
    require(router.initialize()&&router.startupScope(windowsUserPrincipalDigest(a))==healthy&&router.startupScope({})==healthy,
        "one active-user scope exception killed healthy users");
    repaired=true;require(router.initialize()&&router.startupScope(windowsUserPrincipalDigest(b)),
        "a repaired owned user scope could not be retried");
}
void fixedProgramDataAncestorAndProtectionSnapshotRegression(){
    const std::filesystem::path programData=L"C:\\ProgramData",root=programData/L"DevourAgent";
    require(windowsFixedAgentProgramDataAncestor(root,programData,programData),"fixed product child lost shared ProgramData ancestor");
    require(windowsFixedAgentProgramDataAncestor(L"c:\\programdata\\devouragent\\identity",programData,programData),"Windows case-insensitive fixed namespace");
    for(const auto& path:{programData,programData/L"DevourAgentOther",programData/L"Other"/L"DevourAgent",
        std::filesystem::path(L"D:\\ProgramData\\DevourAgent"),programData/L"DevourAgent"/L".."/L"Other",
        std::filesystem::path(L"C:\\ProgramData\\DevourAgent:alternate"),std::filesystem::path(L"\\\\host\\share\\DevourAgent")})
        require(!windowsFixedAgentProgramDataAncestor(path,programData,programData),"shared ancestor exception escaped fixed namespace");
    require(!windowsFixedAgentProgramDataAncestor(root,root,programData),"product leaf was treated as shared ancestor");
    PSECURITY_DESCRIPTOR descriptor{};
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:AI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x116;;;BU)",1,&descriptor,nullptr),"actual ProgramData creation mask fixture");
    const bool ancestor=windowsFixedAgentProgramDataAncestor(root,programData,programData);
    require(validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,true,descriptor,nullptr,!ancestor),"actual shared ProgramData mask refused for fixed product child");
    require(!validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT,true,true,descriptor,nullptr,!ancestor),"reparse ProgramData admitted");
    require(!validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,false,descriptor,nullptr,!ancestor),"aliased ProgramData admitted");
    require(!validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,true,descriptor,nullptr,true),"shared DACL admitted as product leaf");LocalFree(descriptor);
    for(unsigned rights:{0x10000U,0x40U,0x40000U,0x80000U,0x40000000U,0x10000000U}){
        wchar_t text[256]{};swprintf_s(text,L"O:SYG:SYD:AI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x%lx;;;BU)",static_cast<unsigned long>(0x116U|rights));
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(text,1,&descriptor,nullptr),"unsafe shared ancestor fixture");
        require(!validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,true,descriptor,nullptr,false),"shared ancestor dangerous mutation right admitted");LocalFree(descriptor);
    }
    struct Snapshot final:IWindowsProtectionStateFileIo{
        std::array<std::optional<std::vector<std::uint8_t>>,2> files;
        std::optional<WindowsProtectionStateFile> failing;
        WindowsProtectionStateFileRead failure;
        unsigned locks{},writes{},reads{};
        std::optional<unsigned> failWrite;
        WindowsProtectionStateFileIoError lock()override{++locks;return WindowsProtectionStateFileIoError::None;}
        WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile file,std::size_t)override{
            ++reads;if(failing&&*failing==file)return failure;
            const auto& bytes=files[file==WindowsProtectionStateFile::Floor?1U:0U];
            return bytes?WindowsProtectionStateFileRead{.bytes=*bytes}:WindowsProtectionStateFileRead{.error=WindowsProtectionStateFileIoError::NotFound};
        }
        WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile file,std::span<const std::uint8_t> bytes)override{
            ++writes;if(failWrite&&writes==*failWrite)return WindowsProtectionStateFileIoError::StorageFailure;
            files[file==WindowsProtectionStateFile::Floor?1U:0U]=std::vector<std::uint8_t>(bytes.begin(),bytes.end());return WindowsProtectionStateFileIoError::None;
        }
    } snapshot;
    WindowsClientUserPolicy policy;WindowsBootstrapProtectionDiagnostic diagnostic;
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::None&&snapshot.reads==2&&snapshot.locks==0&&snapshot.writes==0,
        "absent protection-v2 snapshot became unsafe or created a writer lock");
    snapshot.failing=WindowsProtectionStateFile::Floor;
    snapshot.failure={.error=WindowsProtectionStateFileIoError::ReparseDetected,.diagnostic={WindowsProtectionStateReadOperation::IdentityDirectory,5U}};
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::ProtectionState&&std::string_view(diagnostic.object)=="identity"&&
        std::string_view(diagnostic.operation)=="PrivateMetadata"&&diagnostic.io_error==3&&diagnostic.store_error==5&&diagnostic.win32_error==5,
        "unsafe metadata was accepted or lost exact object/operation/native error");
    snapshot.failing.reset();WindowsProtectionStateStore writer(snapshot);
    require(writer.saveRecord(protection::JournalRecord{},std::nullopt).saved(),"seed exact completed protection floor fixture");
    snapshot.locks=0;snapshot.writes=0;
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::None&&snapshot.locks==0&&snapshot.writes==0,"valid protection snapshot mutated state");
    const auto saved=snapshot.files;
    snapshot.files[0].reset();
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::ProtectionState&&
        std::string_view(diagnostic.object)=="identity/protection-v2/protection-state-v2.dpapi"&&std::string_view(diagnostic.operation)=="RecordRead","one missing leaf became fresh or lost object identity");
    snapshot.files=saved;snapshot.files[1]->front()^=0xff;
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::ProtectionState&&
        std::string_view(diagnostic.object)=="identity/protection-v2/protection-floor-v2.dpapi"&&std::string_view(diagnostic.operation)=="FloorCodec","corrupt floor became fresh or lost object identity");
    snapshot.files=saved;snapshot.files[0]->front()^=0xff;
    require(inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,&diagnostic)==WindowsBootstrapReason::ProtectionState&&
        std::string_view(diagnostic.operation)=="RecordCodec","corrupt protection record accepted");
    require(snapshot.locks==0&&snapshot.writes==0,"readonly failure diagnostic called lock/write");
    {
        Snapshot orphan;
        WindowsProtectionStateStore orphanWriter(orphan);
        protection::JournalRecord oldOwner;
        oldOwner.mode = protection::ProtectionMode::Strict;
        oldOwner.modeExplicitlyChosen = true;
        oldOwner.owner.principalDigest.fill(1U);oldOwner.owner.logonDigest.fill(2U);oldOwner.owner.authorizationEpoch=1U;
        oldOwner.generation.machineSessionId.fill(3U);oldOwner.generation.value=7U;oldOwner.generationFloor=6U;
        const auto seeded=orphanWriter.saveRecord(oldOwner,std::nullopt);
        require(seeded.saved(),"orphan owner snapshot fixture save");
        const auto retained=orphan.files;orphan.locks=orphan.writes=0;
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(orphan,policy,&diagnostic)==WindowsBootstrapReason::OwnerScope,
            "ordinary prepared validation ignored unknown persisted owner");
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(orphan,policy,&diagnostic,true)==WindowsBootstrapReason::None&&
            orphan.files==retained&&orphan.locks==0&&orphan.writes==0,
            "fresh-uninstalled observation mutated old ownership or rejected dormant authenticated state");
        oldOwner.phase=protection::ProtectionPhase::OnlineProtected;
        require(orphanWriter.saveRecord(oldOwner,seeded.stamp).saved(),"active orphan negative fixture save");
        orphan.locks=orphan.writes=0;
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(orphan,policy,&diagnostic)==WindowsBootstrapReason::OwnerScope&&
            orphan.locks==0&&orphan.writes==0,"ordinary preflight forgave stale active ownership");
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(orphan,policy,&diagnostic,true)==WindowsBootstrapReason::None&&
            orphan.locks==0&&orphan.writes==0,"fresh cleanup could not consume authenticated old active metadata after native absence proof");
    }
    // A process can die after the authenticated Prepared floor, before either
    // the record publication or the Completed floor. Bootstrap validates that
    // authority; only the runtime writer is allowed to finish its publication.
    for(const unsigned failedWrite:{2U,3U}){
        Snapshot interrupted;interrupted.failWrite=failedWrite;
        WindowsProtectionStateStore interruptedWriter(interrupted);
        const auto failed=interruptedWriter.saveRecord(protection::JournalRecord{},std::nullopt);
        require(failed.error==WindowsProtectionStateStoreError::RecoveryRequired&&failed.stamp,
            "interrupted Prepared protection fixture did not retain authenticated authority");
        const auto retained=interrupted.files;interrupted.locks=interrupted.writes=0;
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(interrupted,policy,&diagnostic)==WindowsBootstrapReason::None&&
            interrupted.locks==0&&interrupted.writes==0&&interrupted.files==retained,
            "read-only bootstrap rejected or published an authenticated interrupted Prepared floor");
        interrupted.files[1]->back()^=0xff;
        require(inspectWindowsBootstrapProtectionSnapshotReadOnly(interrupted,policy,&diagnostic)==WindowsBootstrapReason::ProtectionState&&
            interrupted.locks==0&&interrupted.writes==0,
            "read-only bootstrap accepted changed Prepared replay bytes or attempted repair");
    }
}
int main(int argc,char** argv){try{
    privateWriterOrphanAndSharingRetryRegression();
    historicalUserScopeCannotStopHealthyUserRegression();
    if(argc==2&&std::string_view(argv[1])=="--ancestor-parity"){
        nlohmann::json rows=nlohmann::json::array();PSID ti{};
        require(ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&ti),"TI SID");
        for(unsigned mask:{0U,0xa1U,0x10000U,0x1301bfU,0x40U,0x40000U,0x80000U,0x40000000U,0x10000000U})for(bool strict:{false,true})for(bool volume:{false,true}){
            wchar_t text[512]{};swprintf_s(text,L"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:SYD:AI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x%lx;;;S-1-15-2-111-222-333-444-555-666-777)",static_cast<unsigned long>(mask));
            PSECURITY_DESCRIPTOR sd{};require(ConvertStringSecurityDescriptorToSecurityDescriptorW(text,SDDL_REVISION_1,&sd,nullptr),"parity descriptor");
            rows.push_back({{"mask",mask},{"strict",strict},{"volume",volume},{"native",validWindowsFixedUpdateExecutableSecurityDescriptor(sd,true,ti,strict,volume)}});LocalFree(sd);
        }
        LocalFree(ti);std::cout<<rows.dump()<<'\n';return 0;
    }
    fixedProgramDataAncestorAndProtectionSnapshotRegression();
    struct FakeReceipt final:IWindowsPrivateReceiptIo {
        unsigned step{},fail{};bool published{},privateAcl{};std::vector<std::uint8_t> bytes;
        bool boundary(){return ++step!=fail;}
        bool holdPrivateParent()override{return boundary();}
        bool createProtectedTemporary()override{privateAcl=true;return boundary();}
        bool write(std::span<const std::uint8_t> b)override{bytes.assign(b.begin(),b.end());return boundary();}
        bool flush()override{return boundary();}
        bool replace()override{if(!boundary())return false;published=true;return true;}
        bool verifyProtected(std::span<const std::uint8_t> b)override{return boundary()&&privateAcl&&published&&std::ranges::equal(b,bytes);}
    };
    const std::vector<std::uint8_t> receipt{'R','B','U','I','M','P','O','R','T','1','\n'};
    // Every production writer family below routes to these shared algorithms.
    // Model process death by retaining disk state and constructing a NEW IO.
    struct Disk {bool exists{},protectedAcl{},exactInherited{},safe=true;std::vector<std::uint8_t> current{'o','l','d'},temporary;};
    struct RestartWriter final:IWindowsPrivateReceiptIo {
        Disk& disk;unsigned step{},fail{};
        RestartWriter(Disk& d,unsigned f):disk(d),fail(f){}
        bool boundary(){return ++step!=fail;}
        bool holdPrivateParent()override{return disk.safe&&boundary();}
        bool createProtectedTemporary()override{disk.temporary.clear();disk.protectedAcl=true;return boundary();}
        bool write(std::span<const std::uint8_t> b)override{disk.temporary.assign(b.begin(),b.end());return boundary();}
        bool flush()override{return boundary();}
        bool replace()override{if(!boundary())return false;disk.current=disk.temporary;return true;}
        bool verifyProtected(std::span<const std::uint8_t> b)override{return boundary()&&disk.protectedAcl&&std::ranges::equal(b,disk.current);}
    };
    struct RestartCreation final:IWindowsPrivateCreationIo {
        Disk& disk;unsigned step{},fail{};bool empty=true;
        RestartCreation(Disk& d,unsigned f):disk(d),fail(f){}
        bool boundary(){return ++step!=fail;}
        bool holdPrivateParent()override{return disk.safe&&boundary();}
        bool createProtectedOrOpen()override{if(!disk.exists){disk.exists=true;disk.protectedAcl=true;}return boundary();}
        bool observePrivateOrExactInherited()override{return disk.safe&&(disk.protectedAcl||disk.exactInherited)&&boundary();}
        bool validateExistingContent()override{return empty&&boundary();}
        bool sealExactInherited()override{if(!boundary())return false;disk.protectedAcl=true;return true;}
        bool verifyProtected()override{return disk.protectedAcl&&boundary();}
    };
    for(const auto* family:{"identity","stage","wg-session","wg-standby","wg-network","awg-runtime","protection-record","protection-floor","managed-awg","update-record","update-floor","install-history","public-binding","reattach","legacy-receipt","update-policy-receipt"}){
        (void)family;
        const std::vector<std::uint8_t> ciphertext{'c','i','p','h','e','r',7,0,19,0}; // epoch7/floor19 are opaque to IO
        for(unsigned failure=1;failure<=6;++failure){
            Disk disk;const auto old=disk.current;RestartWriter first(disk,failure);
            require(writeWindowsPrivateReceipt(first,ciphertext)!=WindowsPrivateReceiptWriteError::None,"fault not injected");
            require(failure==6 ? disk.current==ciphertext : disk.current==old,"partial write advanced ciphertext/epoch/floor");
            RestartWriter second(disk,0);require(writeWindowsPrivateReceipt(second,ciphertext)==WindowsPrivateReceiptWriteError::None&&disk.current==ciphertext,"fresh writer retry lost exact ciphertext/floors");
            for(bool inherited:{false,true}){
                Disk object;object.exists=inherited;object.exactInherited=inherited;const auto original=object.current;
                RestartCreation create(object,failure);require(!prepareWindowsPrivateObject(create),"creation/seal fault not injected");
                RestartCreation restarted(object,0);require(prepareWindowsPrivateObject(restarted)&&object.protectedAcl&&object.current==original,"new invocation directory/lock recovery mutated content");
            }
        }
    }
    for(bool unsafe:{false,true}){Disk d;d.exists=true;d.safe=!unsafe;d.exactInherited=true;RestartCreation io(d,0);io.empty=false;require(!prepareWindowsPrivateObject(io)&&!d.protectedAcl,"nonempty lock or arbitrary object adopted");}
    for(unsigned failure=0;failure<=6;failure++){FakeReceipt io;io.fail=failure;
        const auto result=writeWindowsPrivateReceipt(io,receipt);
        require((result==WindowsPrivateReceiptWriteError::None)==(failure==0),"private atomic receipt fault boundary");
        require(!io.published||failure==0||failure==6,"write/flush/rename failure published partial authority");}
    {FakeReceipt io;const std::vector<std::uint8_t> cipher(8192,0x71);
        require(writeWindowsPrivateReceipt(io,cipher)!=WindowsPrivateReceiptWriteError::None,"public receipt size bound");
        require(writeWindowsPrivateReceipt(io,cipher,16U*1024U*1024U)==WindowsPrivateReceiptWriteError::None&&io.bytes==cipher,"old-reader cipher export preserved exactly with private writer");}
    PSECURITY_DESCRIPTOR real{};
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)",SDDL_REVISION_1,&real,nullptr),"actual LA04b inherited receipt fixture");
    require(!validWindowsProtectionStateSecurityDescriptor(real)&&validWindowsInheritedPrivateReceiptDescriptor(real),"exact .48 inherited receipt needs protected atomic sealing");LocalFree(real);
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:AI(A;OICIID;FA;;;BA)(A;OICIID;FA;;;SY)",1,&real,nullptr),"inherited directory fixture");
    require(validWindowsInheritedPrivateDescriptor(real,true)&&!validWindowsInheritedPrivateDescriptor(real,false),"exact inherited type boundary");LocalFree(real);
    for(const auto* bad:{L"O:BUG:SYD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)",L"O:BAG:SYD:AI(A;ID;FA;;;BA)(A;ID;FR;;;SY)",L"O:BAG:SYD:AI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FR;;;BU)",L"O:BAG:SYD:AI(A;;FA;;;BA)(A;;FA;;;SY)"}){
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(bad,SDDL_REVISION_1,&real,nullptr),"attack fixture");
        require(!validWindowsInheritedPrivateReceiptDescriptor(real),"unsafe receipt hardening refused");LocalFree(real);}
    const std::string sid="S-1-5-21-11-22-33-1001",hash(64,'a');
    {
        // Saved C-root DACL shape, anonymized principals. Owner and immutable
        // NTFS root proof are separate observations, not fabricated by D:AI.
        require(validWindowsImmutableVolumeRootObservation({true,true,true,true,false,5,0}),"saved root metadata proof");
        PSID ti{};require(ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&ti),"saved root owner fixture");
        for(unsigned extra:{0U,0x40U,0x40000U,0x80000U,0x40000000U,0x10000000U}){
            wchar_t text[2048]{};swprintf_s(text,L"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:SYD:AI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x%lx;;;S-1-5-21-1-2-3-1001)(A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1002)(A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1003)(A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1004)(A;;0x1000a1;;;S-1-15-3-111-222)",static_cast<unsigned long>(0x1301bfU|extra));
            require(ConvertStringSecurityDescriptorToSecurityDescriptorW(text,1,&real,nullptr),"saved DACL shape fixture");
            require(validWindowsFixedUpdateExecutableSecurityDescriptor(real,true,ti,false,true)==(extra==0),"mutation bit did not independently refuse a PASSING actual-root baseline");LocalFree(real);
        }LocalFree(ti);
    }
    require(sha256Equals(hash,std::string(64,'A'))&&!sha256Equals(hash,std::string(64,'b')),"registry lower-case vs native upper-case SHA256; substitution refused");
    require(windowsMachinePrivateStateRequired(L"C:\\ProgramData\\DevourAgent\\identity\\users\\synthetic"),"protected namespace fell through to user storage");
    require(windowsMachinePrivateStateRequired(L"C:\\ProgramData\\Devour\\VpnAgent\\identity"),"legacy product namespace fell through to user storage");
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",1,&real,nullptr),"readonly nonprivate state fixture");
    require(validWindowsFixedUpdateExecutableSecurityDescriptor(real,true,nullptr,true)&&!validWindowsProtectionStateSecurityDescriptor(real),"general path proof was confused with private state proof before NotFound");LocalFree(real);
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&real,nullptr),"actual namespace root fixture");
    require(validWindowsProtectionStateSecurityDescriptor(real),"namespace root has private protected leaf ACL");LocalFree(real);
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:AI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x4;;;BU)",SDDL_REVISION_1,&real,nullptr),"ProgramData CreateDirectory ancestor fixture");
    require(validWindowsFixedUpdateExecutableSecurityDescriptor(real,true,nullptr,false)&&!validWindowsFixedUpdateExecutableSecurityDescriptor(real,true,nullptr,true),"ProgramData is ancestor, never private product leaf");LocalFree(real);
    for(unsigned n:{0U,1U,3U}){
        WindowsClientUserPolicy p{{},{sid},sid,7};
        for(unsigned i=0;i<n;i++){auto s="S-1-5-21-11-22-33-"+std::to_string(1001+i);p.allowedSids.push_back(s);if(i)p.knownSids.push_back(s);}
        const auto policy=encodeWindowsClientUserPolicy(p);
        if(n==0){require(policy.empty(),"empty membership stays invalid; elevated cleanup is independent");continue;}
        nlohmann::json j={{"magic","RBPREP2"},{"root","C:\\ProgramData\\DevourAgent"},{"phase","Prepared"},
            {"policy",std::string(policy.begin(),policy.end())},{"agent","C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe"},
            {"source_agent","C:\\Program Files\\Devour\\bin\\devour-vpn-agent.exe"},
            {"agent_sha256",hash},{"previous_agent_sha256",std::string(64,'b')},{"bootstrap_reason",0},
            {"client","C:\\Program Files\\Devour\\bin\\Devour.exe"},{"script","C:\\Program Files\\Devour\\provision-agent.ps1"}};
        j["values"]={{"AllowedClientSid",{{"type","String"},{"value",sid}}},
            {"AllowedClientSids",{{"type","MultiString"},{"value",p.allowedSids}}},
            {"AllowedClientSha256",{{"type","String"},{"value",hash}}},
            {"IdentityDirectory",{{"type","String"},{"value","C:\\ProgramData\\DevourAgent\\identity"}}},
            {"IndividualUserProofsV1",{{"type","String"},{"value",nlohmann::json{{"magic","RBUACCT1"},{"sids",p.allowedSids}}.dump()}}}};
        j["pins"]={{j["agent"].get<std::string>(),hash},{j["source_agent"].get<std::string>(),hash},{j["client"].get<std::string>(),hash},{j["script"].get<std::string>(),hash}};
        auto doc=decodeWindowsPreparedBootstrap(j.dump());require(doc.has_value(),"actual typed receipt shape, 0/1/N SIDs");
        unsigned paths{},pins{},users{};
        WindowsBootstrapObservations o{
            .privateDirectory=[&](const auto&){++paths;return true;},
            .pinnedFile=[&](const auto&,auto){++pins;return true;},
            .individual=[&](auto){++users;return WindowsIndividualUserEvidence{.canonical=true,.protectedProfile=true};}
        };
        require(validateWindowsPreparedBootstrap(*doc,o)==WindowsBootstrapReason::None,"domain cached/session0 retained proof without interactive logon/DC");
        require(paths==2&&pins==4&&users==n,"real checks called for every entry");
        auto bad=o;bad.privateDirectory=[](const auto&){return false;};
        require(validateWindowsPreparedBootstrap(*doc,bad)==WindowsBootstrapReason::Namespace,"unsafe/reparse namespace before effect");
        bad=o;bad.pinnedFile=[](const auto&,auto){return false;};require(validateWindowsPreparedBootstrap(*doc,bad)==WindowsBootstrapReason::Pin,"source and runtime substitution");
        if(n){bad=o;bad.individual=[](auto){return WindowsIndividualUserEvidence{.canonical=true};};
            require(validateWindowsPreparedBootstrap(*doc,bad)==WindowsBootstrapReason::None,"stale account excluded per SID, recovery/remaining users continue");
            require(!individualWindowsUserAdmitted(bad.individual(sid)),"retained proof alone is not individual admission");}
        const auto original=j;for(const auto& key:{"policy","IdentityDirectory","AllowedClientSids","IndividualUserProofsV1"}){
            j=original;if(std::string(key)=="policy")j[key]="corrupt";
            else if(std::string(key)=="IndividualUserProofsV1"){j["values"][key]["value"]="corrupt";auto d=decodeWindowsPreparedBootstrap(j.dump());require(d&&validateWindowsPreparedBootstrap(*d,o)!=WindowsBootstrapReason::None,"proof corruption");continue;}
            else j["values"][key]["value"]=false;
            require(!decodeWindowsPreparedBootstrap(j.dump()),"invalid policy/type/tuple accepted");
        }
        require(!decodeWindowsPreparedBootstrap("{\"magic\":\"RBPREP1\",\"magic\":\"RBPREP2\"}"),"duplicate authority members");
        // Actual clean/older shared-runtime shape: files and owned adapters
        // do not exist yet. Only this explicit preflight document may defer
        // their existence; candidate/manifest proof is mandatory.
        auto pf=original;pf["magic"]="RBPF1";pf["phase"]="Preflight";
        const std::string bin="C:\\Program Files\\OpenVPN\\bin",bundle="C:\\Program Files\\Devour\\bin\\engines\\openvpn\\";
        const auto installer=bundle+"OpenVPN-2.7.5-I001-amd64.msi",manifest=bundle+"openvpn.manifest.json";
        WindowsOpenVpnPreflightTrust trust{std::filesystem::path(bin),hash,1234,{{"contract","ROVPN001"},{"installerSha256",hash},{"installerBytes",1234}}};
        for(const auto* name:{"openvpn.exe","libcrypto-3-x64.dll","libssl-3-x64.dll","libpkcs11-helper-1.dll","vcruntime140.dll","tapctl.exe"}){
            trust.manifestExpected["runtimePayload"][name]={{"bytes",7},{"sha256",hash},{"signerThumbprint","synthetic"}};
            pf["pins"][bin+"\\"+name]=hash;
        }
        pf["values"]["EnableOpenVpn"]={{"type","DWord"},{"value",1}};
        pf["values"]["OpenVpnExecutablePath"]={{"type","String"},{"value",bin+"\\openvpn.exe"}};
        for(const auto* key:{"OpenVpnExecutableSha256","OpenVpnLibCryptoSha256","OpenVpnLibSslSha256","OpenVpnPkcs11HelperSha256","OpenVpnVcRuntimeSha256"})pf["values"][key]={{"type","String"},{"value",hash}};
        pf["openvpn_pending"]={{"installer",installer},{"installer_sha256",hash},{"installer_bytes",1234},{"manifest",manifest},{"manifest_sha256",hash}};
        pf["pins"][installer]=hash;pf["pins"][manifest]=hash;
        require(!decodeWindowsPreparedBootstrap(pf.dump()),"publication parser admitted pending preflight");
        auto pending=decodeWindowsPreparedBootstrap(pf.dump(),true);require(pending&&pending->preflightOnly,"explicit pending parser");
        const nlohmann::json intent={{"magic","RBOVINT1"},{"phase","Pending"},{"preflight",pf}};
        require(!decodeWindowsPreparedBootstrap(intent.dump())&&decodeWindowsPreparedBootstrap(intent.dump(),true),"pending intent became publication or could not resume absent runtime");
        pf["values"]["OpenVpnAdapterGuid"]={{"type","String"},{"value","{00112233-4455-6677-8899-AABBCCDDEEFF}"}};
        pf["values"]["OpenVpnLanAdapterGuid"]={{"type","String"},{"value","{10213243-5465-7687-98A9-BACBDCEDFE0F}"}};
        auto owned=decodeWindowsPreparedBootstrap(pf.dump(),true);require(owned.has_value(),"typed ownership prepared view");
        const auto primary=windowsPreparedBootstrapOwnedGuid(*owned,L"OpenVpnAdapterGuid"),lan=windowsPreparedBootstrapOwnedGuid(*owned,L"OpenVpnLanAdapterGuid");
        require(primary&&lan&&primary!=lan&&(*primary)[0]==0x33&&(*primary)[4]==0x55&&(*primary)[6]==0x77,"PRODUCTION prepared registry reader lost LAN ownership/native GUID byte order");
        owned->values.erase("OpenVpnLanAdapterGuid");require(!windowsPreparedBootstrapOwnedGuid(*owned,L"OpenVpnLanAdapterGuid"),"missing ownership metadata admitted");
        owned->values["OpenVpnLanAdapterGuid"]={{"type","String"},{"value","malformed"}};require(!windowsPreparedBootstrapOwnedGuid(*owned,L"OpenVpnLanAdapterGuid"),"malformed ownership admitted");
        auto po=o;unsigned runtimeReads{};
        po.pinnedFile=[&](const auto& path,auto){if(path.parent_path()==trust.runtimeDirectory){++runtimeReads;return false;}return true;};
        po.protectedText=[&](const auto&)->std::optional<std::string>{return trust.manifestExpected.dump();};
        po.fileSize=[](const auto&)->std::optional<std::uint64_t>{return 1234;};
        po.pendingPathSafe=[](const auto&){return true;};
        require(validateWindowsPreparedBootstrap(*pending,po,&trust)==WindowsBootstrapReason::None&&runtimeReads==0,"clean/older runtime must not refuse pinned future installer");
        require(validateWindowsPreparedBootstrap(*pending,po)==WindowsBootstrapReason::Pin,"pending without compiled authority refused");
        auto refused=po;refused.pendingPathSafe=[](const auto&){return false;};require(validateWindowsPreparedBootstrap(*pending,refused,&trust)==WindowsBootstrapReason::Pin,"unsafe existing runtime is never pending fallback");
        refused=po;refused.fileSize=[](const auto&)->std::optional<std::uint64_t>{return {};};require(validateWindowsPreparedBootstrap(*pending,refused,&trust)==WindowsBootstrapReason::Pin,"missing installer before stop");
        refused=po;refused.pinnedFile=[&](const auto& path,auto){return path!=std::filesystem::path(installer);};require(validateWindowsPreparedBootstrap(*pending,refused,&trust)==WindowsBootstrapReason::Pin,"wrong candidate digest before stop");
        refused=po;refused.protectedText=[&](const auto&)->std::optional<std::string>{auto m=trust.manifestExpected;m["runtimePayload"]["openvpn.exe"]["sha256"]=std::string(64,'b');return m.dump();};require(validateWindowsPreparedBootstrap(*pending,refused,&trust)==WindowsBootstrapReason::Pin,"manifest/receipt/compiled runtime disagreement");
        auto verified=*pending;verified.pendingOpenVpn=nullptr;runtimeReads=0;
        require(validateWindowsPreparedBootstrap(verified,po,&trust)==WindowsBootstrapReason::Pin&&runtimeReads>0,"nonpending mode retains actual runtime hash check");
        verified.preflightOnly=false;verified.pendingOpenVpn=pending->pendingOpenVpn;
        require(validateWindowsPreparedBootstrap(verified,po,&trust)==WindowsBootstrapReason::Pin,"pending service/publication bypass refused");
    }
    require(windowsBootstrapServiceExit(WindowsBootstrapReason::UserScopes)==0x52420008U,"SCM nonzero stable subreason");
    require(std::string(windowsBootstrapReasonCode(WindowsBootstrapReason::UserScopes))=="RB_BOOT_USER_SCOPES","journal/installer stable identifier");
    std::cout<<"Windows bootstrap readonly/fault boundaries PASS\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
