#include "agent/windows/WindowsManagedAwgPhaseStore.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "ManagedAwgTestFixtures.h"
#include <array>
#include <functional>
#include <iostream>
#include <map>
#include <system_error>
using namespace devour::agent;
using namespace managed_awg_fixture;
namespace {
class FakeIo final : public IWindowsProtectionStateFileIo {
public:
    std::array<std::optional<std::vector<std::uint8_t>>, 2> files;
    std::optional<WindowsProtectionStateFile> failedWrite;
    std::optional<WindowsProtectionStateFileRead> failedRead;
    std::uint32_t writeNativeStatus{};
    std::optional<std::error_code> lockException;
    std::function<bool()> rootReady;
    unsigned locks{};
    WindowsProtectionStateFileIoError lock() override {
        ++locks;
        if (lockException) throw std::system_error(*lockException);
        return !rootReady || rootReady() ? WindowsProtectionStateFileIoError::None : WindowsProtectionStateFileIoError::LockFailure;
    }
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile f, std::size_t maximum) override {
        if (failedRead) return *failedRead;
        auto& v = files[static_cast<std::size_t>(f)-1];
        if (!v) return {.error=WindowsProtectionStateFileIoError::NotFound};
        if (v->size()>maximum) return {.error=WindowsProtectionStateFileIoError::Oversize};
        return {.bytes=*v};
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile f, std::span<const std::uint8_t> b) override {
        if (failedWrite==f) {
            if (writeNativeStatus) (void)windowsManagedAwgDiagnosticFailure(
                static_cast<WindowsManagedAwgDiagnosticStep>(5228U), writeNativeStatus);
            return WindowsProtectionStateFileIoError::StorageFailure;
        }
        files[static_cast<std::size_t>(f)-1]=std::vector<std::uint8_t>(b.begin(),b.end());
        return WindowsProtectionStateFileIoError::None;
    }
};
class RootIo final : public IWindowsManagedAwgPhaseRootIo {
public:
    using Directory = WindowsManagedAwgNativeDirectory;
    std::map<std::filesystem::path, Directory> directories;
    std::vector<std::filesystem::path> created;
    bool namespaceSafe{true};
    bool createSucceeds{true};
    Directory directory(const std::filesystem::path& path, std::uint32_t& error) noexcept override {
        const auto found=directories.find(path);
        const auto result=found==directories.end()?Directory::Missing:found->second;
        error=result==Directory::Missing?3U:(result==Directory::Refused?5U:0U);
        return result;
    }
    bool knownNamespace(const std::filesystem::path&) noexcept override { return namespaceSafe; }
    bool ensurePrivateDirectory(const std::filesystem::path& path) noexcept override {
        std::uint32_t error{};
        // Match the native creator's private-parent requirement. No arbitrary
        // descriptor, reparse point or foreign existing object can be adopted.
        if (!createSucceeds || directory(path.parent_path(),error)!=Directory::Private ||
            directory(path,error)==Directory::Refused) return false;
        directories[path]=Directory::Private; created.push_back(path); return true;
    }
};
void nativeRootsAreInitializedOnlyByTheWriter() {
    using Admission=WindowsManagedAwgNativeRootAdmission;
    using Directory=WindowsManagedAwgNativeDirectory;
    const auto identity=std::filesystem::temp_directory_path()/L"devour-phase-root-fixture"/L"identity";
    for (const bool reserve : {false,true}) {
        auto roots=std::make_shared<RootIo>(); roots->directories[identity]=Directory::Private;
        auto io=std::make_shared<FakeIo>();
        const auto selected=reserve?identity/L"awg-reserve":identity;
        const auto phaseRoot=selected/L"managed-awg-v1";
        io->rootReady=[&] { std::uint32_t error{}; return roots->directory(phaseRoot,error)==Directory::Private &&
            roots->directory(selected,error)==Directory::Private; };
        WindowsManagedAwgPhaseStore store(selected,io,roots);
        expect(roots->created.empty()&&io->locks==0,"constructor mutated a fresh phase namespace");
        std::uint32_t error=99U;
        expect(WindowsManagedAwgPhaseStore::admitNativeRoot(selected,*roots,&error)==Admission::Missing&&error==0U&&
            roots->created.empty()&&io->locks==0,"read-only fresh-root admission created state or refused a private ancestor");
        expect(store.load().error==WindowsManagedAwgStoreError::NotFound,"fresh primary/reserve phase root became storage debt");
        const std::vector<std::filesystem::path> expected=reserve?
            std::vector<std::filesystem::path>{selected,phaseRoot}:std::vector<std::filesystem::path>{phaseRoot};
        expect(roots->created==expected&&io->locks==1U,"reserve intermediate root was not initialized before the phase lock");
        auto r=request(); r.generation=1;
        expect(store.prepare(r)==WindowsManagedAwgStoreError::None&&store.load().loaded(),"newly initialized native root cannot persist its first journal");
        expect(roots->created==expected,"ordinary phase reads recreated an existing private root");
    }
    // A .48 exact inherited directory may be sealed, but only with its already
    // private immediate parent. The root algorithm preserves that requirement.
    auto inherited=std::make_shared<RootIo>(); inherited->directories[identity.parent_path()]=Directory::Private;
    inherited->directories[identity]=Directory::InheritedPrivate;
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(identity,io,inherited);
    expect(store.load().error==WindowsManagedAwgStoreError::NotFound&&inherited->created.size()==2U&&
        inherited->created[0]==identity,"exact inherited identity was not sealed before creating its own phase root");
}
void unsafePhaseRootsAreNeverFreshAuthority() {
    using Admission=WindowsManagedAwgNativeRootAdmission;
    using Directory=WindowsManagedAwgNativeDirectory;
    const auto identity=std::filesystem::temp_directory_path()/L"devour-phase-refusal-fixture"/L"identity";
    for (const auto& refused : {identity,identity/L"awg-reserve",identity/L"awg-reserve"/L"managed-awg-v1",
        identity/L"awg-reserve"/L"managed-awg-v1"/L"protection-v2"}) {
        auto roots=std::make_shared<RootIo>(); roots->directories[identity]=Directory::Private;
        roots->directories[identity/L"awg-reserve"]=Directory::Private;
        roots->directories[identity/L"awg-reserve"/L"managed-awg-v1"]=Directory::Private;
        roots->directories[refused]=Directory::Refused;
        auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(identity/L"awg-reserve",io,roots);
        std::uint32_t error{};
        expect(WindowsManagedAwgPhaseStore::admitNativeRoot(identity/L"awg-reserve",*roots,&error)==Admission::Refused&&error==5U,
            "foreign/reparse/tampered phase-root metadata admitted");
        expect(store.load().error==WindowsManagedAwgStoreError::StorageFailure&&roots->created.empty()&&io->locks==0,
            "unsafe root reached a writer or became NotFound");
    }
    auto roots=std::make_shared<RootIo>(); roots->directories[identity]=Directory::Private;
    roots->directories[identity/L"managed-awg-v1"]=Directory::Private; roots->namespaceSafe=false;
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(identity,io,roots);
    std::uint32_t error{};
    expect(WindowsManagedAwgPhaseStore::admitNativeRoot(identity,*roots,&error)==Admission::Refused&&error==13U&&
        store.load().error==WindowsManagedAwgStoreError::StorageFailure&&roots->created.empty()&&io->locks==0,
        "unknown phase files were repaired or ignored");
    roots->directories.erase(identity); roots->namespaceSafe=true;
    expect(WindowsManagedAwgPhaseStore::admitNativeRoot(identity,*roots)==Admission::Refused,
        "missing caller identity was synthesized from an arbitrary ancestor");
}
void move(WindowsManagedAwgPhaseStore& s, AgentManagedAwgJournalPhase p) {
    auto state=s.load(); expect(state.loaded(),"missing transition authority");
    auto next=*state.record; next.phase=p;
    expect(s.replace(*state.record,next)==WindowsManagedAwgStoreError::None,"phase write failed");
}
void journalDiagnosticsRetainNativeReadWriteAndPolicyBoundaries() {
    WindowsManagedAwgDiagnosticScope scope;
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(io);
    expect(store.load().error==WindowsManagedAwgStoreError::NotFound &&
        windowsManagedAwgDiagnosticDetail().step==WindowsManagedAwgDiagnosticStep::None,
        "expected missing phase pair contaminated startup diagnostics");
    io->lockException=std::error_code(5, std::generic_category());
    expect(store.load().error==WindowsManagedAwgStoreError::InvalidRecord &&
        windowsManagedAwgDiagnosticDetail().status==0U,
        "generic errno was mislabeled as a native Win32 status");
    windowsManagedAwgDiagnosticReset();
    io->lockException=std::error_code(5, std::system_category());
    expect(store.load().error==WindowsManagedAwgStoreError::InvalidRecord &&
        windowsManagedAwgDiagnosticDetail().status==5U,
        "native system-category exception lost its Win32 status");
    io->lockException.reset(); windowsManagedAwgDiagnosticReset();
    io->failedRead=WindowsProtectionStateFileRead{.error=WindowsProtectionStateFileIoError::StorageFailure,
        .diagnostic={WindowsProtectionStateReadOperation::Read, 23U}};
    expect(store.load().error==WindowsManagedAwgStoreError::StorageFailure &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step)==5030U+
            static_cast<std::uint32_t>(WindowsProtectionStateReadOperation::Read) &&
        windowsManagedAwgDiagnosticDetail().status==23U,
        "phase read lost the injected native API status or operation");
    io->failedRead.reset(); windowsManagedAwgDiagnosticReset();
    auto r=request(); r.generation=1U;
    io->failedWrite=WindowsProtectionStateFile::Record; io->writeNativeStatus=112U;
    expect(store.prepare(r)==WindowsManagedAwgStoreError::StorageFailure &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step)==5228U &&
        windowsManagedAwgDiagnosticDetail().status==112U,
        "phase fallback replaced native atomic write diagnostics");
    (void)windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(5103U), 33U);
    expect(windowsManagedAwgDiagnosticDetail().status==112U,
        "cleanup replaced the primary native failure");
    windowsManagedAwgDiagnosticReset(); io->writeNativeStatus=0U;
    expect(store.prepare(r)==WindowsManagedAwgStoreError::StorageFailure &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step)==5008U &&
        windowsManagedAwgDiagnosticDetail().status==0U,
        "abstract write failure fabricated a native error");
    windowsManagedAwgDiagnosticReset(); io->failedWrite.reset();
    expect(store.prepare(r)==WindowsManagedAwgStoreError::None &&
        windowsManagedAwgDiagnosticDetail().step==WindowsManagedAwgDiagnosticStep::None,
        "a fresh successful phase operation inherited failed-operation diagnostics");
}
void completedFloorAndReplay() {
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(io);
    auto r=request(); r.generation=1;
    expect(store.load().error==WindowsManagedAwgStoreError::NotFound,"empty pair");
    expect(store.prepare(r)==WindowsManagedAwgStoreError::None,"prepare");
    expect(store.prepare(r)==WindowsManagedAwgStoreError::None,"same prepare replay");
    auto foreign=r; foreign.principalDigest=h('7');
    expect(store.prepare(foreign)==WindowsManagedAwgStoreError::Conflict,"foreign principal changed immutable request");
    move(store,AgentManagedAwgJournalPhase::StopRequested);
    move(store,AgentManagedAwgJournalPhase::HelperStopped);
    move(store,AgentManagedAwgJournalPhase::NetworkCleanupProved);
    move(store,AgentManagedAwgJournalPhase::PermitsRemoved);
    move(store,AgentManagedAwgJournalPhase::Completed);
    expect(!agentManagedAwgReleaseBlocked(*store.load().record),"completed remains debt");
    expect(store.prepare(r)==WindowsManagedAwgStoreError::Conflict,"completed generation replay");
    r.generation=2; r.operationId="22222222-2222-3333-4444-555555555555";
    expect(store.prepare(r)==WindowsManagedAwgStoreError::None,"next generation");
    expect(store.load().generationFloor==2,"floor not retained");
}
void interruptedWriteIsCleanupOnly() {
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(io);
    auto r=request(); r.generation=1; expect(store.prepare(r)==WindowsManagedAwgStoreError::None,"prepare");
    io->failedWrite=WindowsProtectionStateFile::Floor;
    auto first=*store.load().record; auto next=first; next.phase=AgentManagedAwgJournalPhase::GlobalBlockArmed;
    expect(store.replace(first,next)==WindowsManagedAwgStoreError::StorageFailure,"fault was hidden");
    auto state=store.load(); expect(state.loaded() && state.interruptedWrite,"one write ahead not recovered as debt");
    next=*state.record; next.phase=AgentManagedAwgJournalPhase::EndpointPermitArmed;
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::Conflict,"interrupted journal launches");
    next=*state.record; next.phase=AgentManagedAwgJournalPhase::StopRequested;
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::StorageFailure,"cleanup floor fault hidden");
    state=store.load(); expect(state.loaded() && state.interruptedWrite,"multiple cleanup writes lost authority");
    io->failedWrite.reset(); move(store,AgentManagedAwgJournalPhase::HelperStopped);
    expect(!store.load().interruptedWrite,"cleanup did not repair paired floor");
    (*io->files[0])[0]^=1;
    expect(!store.load().loaded(),"corrupt journal admitted");
    expect(store.prepare(r)==WindowsManagedAwgStoreError::Conflict,"corrupt pair reset");
}
void missingOrCorruptFloorDoesNotAuthorizeLaunch() {
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(io);
    auto r=request(); r.generation=1;
    io->failedWrite=WindowsProtectionStateFile::Floor;
    expect(store.prepare(r)==WindowsManagedAwgStoreError::StorageFailure,"initial fault");
    auto state=store.load(); expect(state.loaded() && state.interruptedWrite,"initial record-only debt");
    expect(store.prepare(r)==WindowsManagedAwgStoreError::Conflict,"record-only replay launches");
    io->failedWrite.reset(); move(store,AgentManagedAwgJournalPhase::StopRequested);
    io->files[1]=std::vector<std::uint8_t>{'{','}'};
    expect(!store.load().loaded(),"corrupt floor accepted");
}
void payloadRoleCheckpointsKeepImmutableAuthority() {
    auto io=std::make_shared<FakeIo>(); WindowsManagedAwgPhaseStore store(io);
    auto r=request(); r.generation=1; r.agentOwnsPayload=true;
    expect(store.prepare(r)==WindowsManagedAwgStoreError::None,"payload prepare");
    for (const auto phase : {AgentManagedAwgJournalPhase::GlobalBlockArmed, AgentManagedAwgJournalPhase::EndpointPermitArmed,
        AgentManagedAwgJournalPhase::HelperStartRequested, AgentManagedAwgJournalPhase::HelperStarted}) move(store,phase);
    auto state=store.load(); auto next=*state.record;
    auto neutral=observation(r); neutral.payloadActive=false;
    neutral.network.interfaceAddresses.clear(); neutral.network.ownedRoutes.clear(); neutral.network.dnsServers.clear();
    neutral.observationDigest=digestAgentManagedAwgNativeObservation(neutral);
    next.phase=AgentManagedAwgJournalPhase::NativeObservationAccepted; next.observation=neutral;
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::None,"neutral native proof");
    state=store.load(); next=*state.record; next.phase=AgentManagedAwgJournalPhase::TunnelPermitsCommitted;
    auto permits=receipt(r,neutral); permits.tunnelPermitReceipts.clear(); permits.dnsPermitReceipts.clear(); next.networkReceipt=permits;
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::None,"neutral endpoint receipt");
    state=store.load(); next=*state.record;
    const auto active=observation(r); next.observation=active; next.networkReceipt=receipt(r,active);
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::None,"same-phase promotion checkpoint");
    move(store,AgentManagedAwgJournalPhase::PublishedOnline);
    state=store.load(); next=*state.record; next.observation=neutral; next.networkReceipt=permits;
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::None && !agentManagedAwgOnlineReady(*store.load().record),
        "same-phase suspension checkpoint lost neutral role");
    state=store.load(); next=*state.record; next.request.candidateDigest=h('7');
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::Conflict,"role checkpoint rewrote immutable candidate");
    io->failedWrite=WindowsProtectionStateFile::Floor;
    next=*state.record; next.observation=active; next.networkReceipt=receipt(r,active);
    expect(store.replace(*state.record,next)==WindowsManagedAwgStoreError::StorageFailure,"role checkpoint floor failure hidden");
    state=store.load(); expect(state.loaded() && state.interruptedWrite,"role checkpoint failure lost cleanup debt");
    expect(store.replace(*state.record,*state.record)==WindowsManagedAwgStoreError::Conflict,"interrupted role checkpoint authorized resume");
}
}
int main() { try { nativeRootsAreInitializedOnlyByTheWriter(); unsafePhaseRootsAreNeverFreshAuthority();
    journalDiagnosticsRetainNativeReadWriteAndPolicyBoundaries();
    completedFloorAndReplay(); interruptedWriteIsCleanupOnly(); missingOrCorruptFloorDoesNotAuthorizeLaunch(); payloadRoleCheckpointsKeepImmutableAuthority();
    std::cout<<"PASS managed AWG protected pair faults/replay/cleanup\n"; return 0;
} catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; } }
