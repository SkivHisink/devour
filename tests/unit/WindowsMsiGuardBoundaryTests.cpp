// Production boundaries, inert callbacks and synthetic descriptors. No MSI,
// SCM, WFP or registry mutation. Explicit fixture modes use fresh test roots
// and inert console children only; default boundaries remain in memory.
#include "../../packaging/windows/DevourMsiGuard.cpp"
#include <iostream>
#include <fstream>
#include <stdexcept>
void expect(bool b,const char* s){if(!b)throw std::runtime_error(s);}
void pinnedMsiRepinRegressions(){
 const std::wstring same(64,L'a'), incoming(64,L'b');
 const auto pins=L"Wintun:"+same+L",WireGuard:"+incoming+L",Xray:"+incoming;
 std::vector<std::wstring_view> consulted,removed;
 auto installed=[&](const auto& file)->std::optional<std::string>{
  consulted.push_back(file.id);
  if(file.id==L"Xray")return std::nullopt;
  return std::string(64,'a');
 };
 auto remove=[&](const auto& file){removed.push_back(file.id);};
 const auto required=selectMsiRepinFiles(pins,installed,remove);
 expect(consulted.size()==3&&removed==std::vector<std::wstring_view>{L"WireGuard"},
  "same-version repin replaces the changed file only, keeping identical files and leaving missing files to InstallFiles");
 expect(required==L"WireGuard:"+incoming+L":"+same,"deferred data includes only the selected removal and its pins");
 for(const auto& [replacement,expected]:std::array<std::pair<std::optional<std::string>,bool>,4>{
  std::pair{std::optional<std::string>{},false},
  std::pair{std::optional{std::string(64,'a')},false},
  std::pair{std::optional{std::string(64,'c')},false},
  std::pair{std::optional{std::string(64,'b')},true}}){
  consulted.clear();
  const bool verified=verifyMsiRepinFiles(required,[&](const auto& file){
   consulted.push_back(file.id);
   return replacement;
  },[](const auto&){return true;});
  expect(verified==expected&&consulted==std::vector<std::wstring_view>{L"WireGuard"},
   "a selected removal requires its exact replacement without requiring the missing optional Xray copy");
 }
 const auto retainedXray=selectMsiRepinFiles(L"Xray:"+incoming,
  [](const auto&){return std::optional{std::string(64,'a')};},remove);
 const auto originalXray=[](const auto&){return std::optional{std::string(64,'a')};};
 const std::wstring xrayPath=L"C:\\Program Files\\Devour\\bin\\engines\\xray\\xray.exe";
 constexpr wchar_t foreignDeletion[]=L"\\??\\C:\\Other\\xray.exe\0\0";
 constexpr wchar_t xrayDeletion[]=L"\\??\\C:\\Program Files\\Devour\\bin\\engines\\Xray\\Xray.exe\0\0";
 expect(verifyMsiRepinFiles(retainedXray,originalXray,[&](const auto&){
  return !pendingMsiRepinChange(std::wstring_view(foreignDeletion,std::size(foreignDeletion)),xrayPath);
 }),
  "an optional Xray copy failure must not roll back while the exact old file remains");
 expect(!verifyMsiRepinFiles(retainedXray,originalXray,[&](const auto&){
  return !pendingMsiRepinChange(std::wstring_view(xrayDeletion,std::size(xrayDeletion)),xrayPath);
 }),"a scheduled removal cannot count as a retained optional engine");
 const auto noRemoval=selectMsiRepinFiles(L"Xray:"+incoming,installed,remove);
 expect(noRemoval.empty()&&verifyMsiRepinFiles(noRemoval,[](const auto&)->std::optional<std::string>{
  throw std::runtime_error("an optional copy with no removal must not be required");
 },[](const auto&) { return false; }),"an optional copy failure without a selected removal leaves the transaction eligible to commit");
 for(const auto& bad:{L"WireGuard:"+incoming+L",WireGuard:"+same,L"Unknown:"+same,std::wstring(L"WireGuard:invalid")}){
  consulted.clear();removed.clear();bool refused=false;
  try{selectMsiRepinFiles(bad,installed,remove);}catch(...){refused=true;}
  expect(refused&&consulted.empty()&&removed.empty(),"malformed repin metadata cannot select a file");
 }
}
bool descriptor(const wchar_t* text,bool parent=false,bool immutable=false){
 PSECURITY_DESCRIPTOR raw{};
 expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(text,SDDL_REVISION_1,&raw,nullptr),"fixture descriptor");
 const bool result=safeDescriptor(raw,parent,immutable);LocalFree(raw);return result;
}
void nativeOperationDebtRegressions(){
 const std::string attempt="00000000-0000-4000-8000-000000000001",boot="00000000-0000-4000-8000-000000000002",lease="00000000-0000-4000-8000-000000000003";
 const auto prefix=std::string("{\"magic\":\"RBNATIVE1\",\"state\":\"");
 const auto suffix="\",\"attempt\":\""+attempt+"\",\"mutated\":true";
 const auto ownership=",\"boot\":\""+boot+"\",\"owner\":123,\"birth\":132000000000000000,\"lease\":\""+lease+"\"";
 const auto pending=prefix+"PENDING"+suffix+ownership+"}",terminal=prefix+"TERMINAL"+suffix+ownership+",\"exit\":0}";
 unsigned observations{};
 auto active=[&](const NativeOperationOwner& owner){++observations;expect(owner.boot==boot&&owner.lease==lease&&owner.process==123&&owner.birth==132000000000000000ULL,"new native debt ownership is passed intact to observer");return true;};
 auto orphan=[&](const NativeOperationOwner& owner){(void)active(owner);return false;};
 for(const bool coordinator:{false,true}){
  expect(nativeOperationDebtBlocks(pending,attempt,false,coordinator,active),"live native owner/job blocks both native cleanup and PowerShell coordinator");
  expect(!nativeOperationDebtBlocks(pending,attempt,false,coordinator,orphan),"proven orphan new debt permits native or script recovery while original journal remains retained");
  expect(nativeOperationDebtBlocks(terminal,attempt,false,coordinator,active),"terminal publication with a still-active descendant job cannot admit concurrent cleanup");
  expect(!nativeOperationDebtBlocks(terminal,attempt,false,coordinator,orphan),"new terminal schema admits a quiescent subsequent operation");
 }
 expect(nativeOperationDebtBlocks(terminal,attempt,true,false,orphan),"same-attempt terminal debt still prevents unsafe rollback compensation");
 const auto legacyPending=prefix+"PENDING"+suffix+"}",legacyTerminal=prefix+"TERMINAL"+suffix+",\"exit\":0}";
 const auto before=observations;
 expect(nativeOperationDebtBlocks(legacyPending,attempt,false,false,active)&&!nativeOperationDebtBlocks(legacyPending,attempt,false,true,active),
  "legacy pending debt permits only PS census/reconciliation and cannot enter native GPO cleanup without ownership proof");
 expect(!nativeOperationDebtBlocks(legacyTerminal,attempt,false,false,active)&&observations==before,"legacy terminal compatibility does not invent an owner");
 bool malformed=false;try{(void)nativeOperationDebtBlocks(pending.substr(0,pending.size()-1)+",\"extra\":1}",attempt,false,false,orphan);}catch(...){malformed=true;}
 expect(malformed,"noncanonical/extra native debt fields fail closed");
 bool unknown=false;try{(void)nativeOperationDebtBlocks(pending,attempt,false,false,[](const NativeOperationOwner&)->bool{throw std::runtime_error("unreadable native job");});}catch(...){unknown=true;}
 expect(unknown,"unreadable native owner/job cannot be treated as an orphan");
 NativeOperationOwner owner{boot,lease,123,132000000000000000ULL,false};unsigned processes{},jobs{};
 expect(observeNativeOperationOwner(owner,boot,[&]{++processes;return false;},[&]{++jobs;return true;})&&processes==1&&jobs==1,
  "dead helper with live orphan native child remains busy through retained per-operation job");
 processes=jobs=0;
 expect(observeNativeOperationOwner(owner,boot,[&]{++processes;return true;},[&]{++jobs;return false;})&&processes==1&&jobs==0,
  "live exact owner is busy before examining descendants");
 processes=jobs=0;
 expect(!observeNativeOperationOwner(owner,boot,[&]{++processes;return false;},[&]{++jobs;return false;})&&processes==1&&jobs==1,
  "dead/reused owner PID plus empty or absent exact job proves orphan ownership");
 processes=jobs=0;
 expect(!observeNativeOperationOwner(owner,lease,[&]{++processes;return true;},[&]{++jobs;return true;})&&processes==0&&jobs==0,
  "changed kernel boot identity proves previous native descendants cannot still run");
 owner.terminal=true;processes=jobs=0;
 expect(observeNativeOperationOwner(owner,boot,[&]{++processes;return true;},[&]{++jobs;return true;})&&processes==0&&jobs==1,
  "terminal journal ignores publisher PID but still proves descendant job quiescence");
}
void legacyNativeCensusRegressions(){
 const std::wstring system=L"C:\\Windows\\System32\\msiexec.exe",wow=L"C:\\Windows\\SysWOW64\\msiexec.exe";
 const auto server=LegacyNativeProcess{100,4,1000,L"msiexec.exe",system,L"\""+system+L"\" -Embedding 00112233445566778899aabbccddeeff 3 200",true,0};
 const auto client=LegacyNativeProcess{200,300,900,L"msiexec.exe",system,L"\""+system+L"\" /x {00112233-4455-6677-8899-aabbccddeeff}",true,1};
 const auto service=LegacyNativeProcess{300,4,800,L"msiexec.exe",system,L"\""+system+L"\" /V",true,0};
 const std::vector<LegacyNativeProcess> own{server,client,service};
 auto admitted=[&](std::vector<LegacyNativeProcess> fixture){try{return legacyNativeInventoryQuiescent(fixture,100,system,wow);}catch(...){return false;}};
 expect(admitted(own),"legacy GPO uninstall admits its canonical Session0 MSI server, RPC client outside ancestry and service engine");
 auto fixture=own;fixture[0].image=L"C:\\attacker\\msiexec.exe";expect(!admitted(fixture),"foreign same-name MSI server cannot establish execution ownership");
 fixture=own;fixture[0].session=1;expect(!admitted(fixture),"interactive same-name server cannot establish MSI execution ownership");
 fixture=own;fixture[0].command=L"msiexec.exe -Embedding forged";expect(!admitted(fixture),"unrecognized MSI server command cannot authorize generic RPC clients");
 fixture=own;fixture[1].readable=false;expect(!admitted(fixture),"unreadable possible MSI native owner remains busy");
 fixture=own;fixture[1].command=L"msiexec.exe /i C:\\protected-stage\\OpenVPN-2.7.5-I001-amd64.msi /quiet";expect(!admitted(fixture),"frozen legacy retained OpenVPN MSI command remains busy even with own engine proof");
 for(const auto name:{L"tapctl.exe",L"pnputil.exe",L"devcon.exe",L"dism.exe",L"sc.exe"}){
  fixture=own;fixture.push_back({400,0,900,name,L"",L"",false,0});expect(!admitted(fixture),"live native mutator blocks legacy reconciliation");
 }
 for(const auto command:{L"powershell.exe -File C:\\Devour\\provision-agent.ps1",L"powershell.exe -Command RunRetainedChild",L"powershell.exe -EncodedCommand UgB1AG4AUgBlAHQAYQBpAG4AZQBkAEMAaABpAGwAZAA=",L"powershell.exe -en UgB1AG4AUgBlAHQAYQBpAG4AZQBkAEMAaABpAGwAZAA=",L"powershell.exe -EncodedCommand broken"}){
  fixture=own;fixture.push_back({400,0,900,L"powershell.exe",L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",command,true,0});expect(!admitted(fixture),"live or undecodable PowerShell retention owner blocks legacy native cleanup");
 }
 fixture=own;fixture.push_back({400,0,900,L"DevourVpnAgent.exe",L"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe",L"DevourVpnAgent.exe --prepare-protection-uninstall",true,0});expect(!admitted(fixture),"active Devour maintenance owner cannot be bypassed");
 fixture=own;fixture.push_back({400,0,900,L"DevourVpnAgent.exe",L"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe",L"\"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe\"",true,0});expect(admitted(fixture),"normal service process remains subject to exact SCM ownership then reversible stop, not mistaken for retention work");
 fixture=own;fixture[0].command=L"msiexec.exe /x {00112233-4455-6677-8899-aabbccddeeff}";fixture[0].parent=300;
 expect(admitted(fixture),"birth-ordered canonical /V ancestor proves an MSI host without a server marker on current child");
 fixture[2].birth=2000;expect(!admitted(fixture),"reused parent PID born after child cannot establish MSI execution proof");
 fixture=own;fixture.push_back(server);expect(!admitted(fixture),"ambiguous duplicate process identities refuse legacy recovery");
}
void uninstallPolicyAndCandidateRegressions(){
 struct PolicyFixture{bool present;DWORD enabled;const wchar_t* value;};
 for(const auto policy:{PolicyFixture{true,0,L"RemoteSigned"},PolicyFixture{true,1,L"Restricted"},
                        PolicyFixture{true,1,L"AllSigned"},PolicyFixture{false,0,L"ALLSIGNED"},
                        PolicyFixture{false,0,L""},PolicyFixture{true,1,L"RemoteSigned"}}){
  const bool blocked=devour::installer::policyRefusesScript(policy.present,policy.enabled,policy.value);
  unsigned checks{},scripts{},native{},refusals{};
  auto check=[&]{++checks;if(blocked)nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"ReadGroupPolicy",L"MachinePolicy/UserPolicy",ERROR_ACCESS_DISABLED_BY_POLICY);};
  auto log=[&](const NativeFailure& failure){++refusals;expect(failure.code==L"RB_POWERSHELL_POLICY_REFUSED"&&failure.error==ERROR_ACCESS_DISABLED_BY_POLICY,"native selection retains precise policy evidence");};
  requireProvisioningScriptPolicy(true,false,check);
  expect(checks==0,"full REMOVE=ALL without UPGRADINGPRODUCTCODE must reach deferred native preparation before reading script policy");
  for(const auto operation:{std::pair{false,false},std::pair{false,true},std::pair{true,true}}){
   bool refused=false;const auto before=checks;
   try{requireProvisioningScriptPolicy(operation.first,operation.second,check);}
   catch(const NativeFailure& failure){refused=failure.code==L"RB_POWERSHELL_POLICY_REFUSED";}
   expect(checks==before+1&&refused==blocked,"install, repair and upgrade retain the required script GPO gate");
  }
  const bool stagedScripts=uninstallScriptsAllowed(check,log);
  expect(stagedScripts==!blocked&&refusals==(blocked?1U:0U),"denied GPO selects a native-only retained bridge while scripts remain unexecuted");
  const bool usedScripts=executeUninstallCleanup(!stagedScripts,check,[&]{++scripts;},[&]{++native;},log);
  expect(usedScripts==!blocked&&scripts==(blocked?0U:1U)&&native==(blocked?1U:0U),"staged full uninstall dispatches exactly one admitted cleanup route");
  scripts=native=refusals=0;
  const auto before=checks;
  expect(!executeUninstallCleanup(true,check,[&]{++scripts;},[&]{++native;},log)&&checks==before&&scripts==0&&native==1,
   "missing-script native bridge never attempts PowerShell or reads its policy");
 }
 unsigned scripts{},native{},refusals{},checks{};
 auto denied=[&]{++checks;nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"ReadPolicy",L"ExecutionPolicy",ERROR_ACCESS_DISABLED_BY_POLICY);};
 auto log=[&](const NativeFailure& failure){++refusals;expect(failure.path==L"ExecutionPolicy","changed-GPO evidence is preserved");};
 expect(!executeUninstallCleanup(false,denied,[&]{++scripts;},[&]{++native;},log)&&checks==1&&scripts==0&&native==1&&refusals==1,
  "GPO introduced after script bridge preparation reaches existing complete native cleanup at COMMIT");
 scripts=native=refusals=checks=0;
 expect(!executeUninstallCleanup(false,[&]{++checks;},[&]{++scripts;denied();},[&]{++native;},log)&&checks==2&&scripts==1&&native==1&&refusals==1,
  "GPO introduced at runProvisioner policy recheck falls back to native without executing a prohibited script");
 bool foreignFailure=false;scripts=native=refusals=0;
 try{executeUninstallCleanup(false,[]{},[&]{++scripts;nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyUninstallBridgeSha256",L"bridge",ERROR_CRC);},[&]{++native;},log);}
 catch(const NativeFailure& failure){foreignFailure=failure.code==L"RB_MSI_PIN_REFUSED";}
 expect(foreignFailure&&scripts==1&&native==0&&refusals==0,"native fallback never swallows an unrelated trust refusal");

 const std::array<std::wstring,2> candidates{L"C:\\Program Files\\Devour\\bin\\devour-vpn-agent.exe",L"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe"};
 struct Candidate{bool exists;const wchar_t* security;std::string hash;bool imports;};
 const auto trusted=L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
 const auto foreign=L"O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
 const std::string pin(64,'a'),corrupt(64,'b');
 auto choose=[&](const std::array<Candidate,2>& fixture,std::vector<std::wstring>& visited,std::vector<NativeFailure>& rejected){
  return selectCleanupAgentCandidate(candidates,[&](const auto& path){
   visited.push_back(path);const auto index=path==candidates[0]?0U:1U;expect(path==candidates[index],"only exact fixed package/service candidate paths are considered");
   const auto& file=fixture[index];if(!file.exists)return false;
   if(!descriptor(file.security))nativeFailure(L"RB_MSI_FILE_REFUSED",L"VerifyFileDescriptor",path,ERROR_ACCESS_DENIED);
   if(file.hash!=pin)nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyCleanupAgentSha256",path,ERROR_CRC);
   if(!file.imports)nativeFailure(L"RB_MSI_AGENT_IMPORT_REFUSED",L"VerifySystemImports",path,ERROR_BAD_EXE_FORMAT);
   return true;
  },[&](const NativeFailure& failure){rejected.push_back(failure);});
 };
 std::vector<std::wstring> visited;std::vector<NativeFailure> rejected;
 expect(choose({Candidate{true,trusted,corrupt,true},Candidate{true,trusted,pin,true}},visited,rejected)==candidates[1]&&visited.size()==2&&rejected.size()==1&&
  rejected[0].code==L"RB_MSI_PIN_REFUSED"&&rejected[0].path==candidates[0],"corrupt Program Files agent cannot mask separately owned, pinned ProgramData agent");
 for(const auto first:{Candidate{false,trusted,pin,true},Candidate{true,foreign,pin,true},Candidate{true,trusted,pin,false}}){
  visited.clear();rejected.clear();
  expect(choose({first,Candidate{true,trusted,pin,true}},visited,rejected)==candidates[1]&&visited.size()==2&&rejected.size()==1,
   "missing, foreign-owned or import-unsafe first candidate is never selected and cannot suppress a valid second candidate");
 }
 visited.clear();rejected.clear();
 expect(choose({Candidate{true,trusted,pin,true},Candidate{true,foreign,pin,true}},visited,rejected)==candidates[0]&&visited.size()==1&&rejected.empty(),
  "valid first candidate stops search before touching another namespace");
 visited.clear();rejected.clear();bool allRefused=false;
 try{(void)choose({Candidate{true,trusted,corrupt,true},Candidate{true,foreign,pin,true}},visited,rejected);}
 catch(const NativeFailure& failure){allRefused=failure.code==L"RB_MSI_PIN_REFUSED"&&failure.error==ERROR_CRC&&failure.path==candidates[0];}
 expect(allRefused&&visited.size()==2&&rejected.size()==2,"all fixed candidates must be exhausted before precise first trust refusal is surfaced");
 visited.clear();rejected.clear();allRefused=false;
 try{(void)choose({Candidate{false,trusted,pin,true},Candidate{false,trusted,pin,true}},visited,rejected);}
 catch(const NativeFailure& failure){allRefused=failure.code==L"RB_MSI_CLEANUP_AGENT_MISSING";}
 expect(allRefused&&visited.size()==2&&rejected.size()==2,"both missing cleanup copies refuse after exhaustive fixed-path search");
}
void uninstallMissingImageAndProtectionRegressions(){
 nlohmann::json doc{{"services",nlohmann::json::array({{{"name","DevourVpnAgent"},{"start",SERVICE_AUTO_START},{"running",true}}})},{"agent_sha256",""},{"agent_image_present",false}};
 expect(validUninstallAgentSnapshot(doc)&&!uninstallAgentImagePresent(doc),"own services + missing private EXE is an explicit admitted uninstall snapshot, never rollback start authority");
 unsigned reads{};expect(snapshotUninstallAgent(true,[&]{++reads;return std::string{};}).empty()&&reads==1,"missing original image retains absence after trusted cleanup backup selection");
 expect(snapshotUninstallAgent(false,[&]{++reads;return std::string(64,'a');}).empty()&&reads==1,"no services do not open an irrelevant image");
 doc["agent_image_present"]=true;expect(!validUninstallAgentSnapshot(doc),"present image requires original SHA256");
 doc["agent_sha256"]=std::string(64,'a');expect(validUninstallAgentSnapshot(doc)&&uninstallAgentImagePresent(doc),"present original image retains pinned rollback authority");
 doc.erase("agent_image_present");expect(validUninstallAgentSnapshot(doc)&&uninstallAgentImagePresent(doc),"legacy seven-field native uninstall snapshots keep original semantics");
 doc["agent_sha256"]="";expect(!validUninstallAgentSnapshot(doc),"old snapshot with own services cannot silently reinterpret missing pin as missing image");
 std::vector<std::string> events;bool strict=true;
 prepareUninstallProtection([&]{events.push_back("owned-stop-and-process-drain");},[&]{events.push_back("exact-owned-wfp-release");strict=false;},[&]{events.push_back("publish-stopped");});
 expect(!strict&&events==std::vector<std::string>{"owned-stop-and-process-drain","exact-owned-wfp-release","publish-stopped"},"owned Strict release is completed before payload removal and later commit bridge loss");
 // The subsequent final commit can lose its bridge; it has no retained block.
 bool commitFailure=false;try{nativeFailure(L"RB_MSI_FILE_REFUSED",L"OpenFile",L"synthetic missing committed bridge",ERROR_FILE_NOT_FOUND);}catch(const NativeFailure&){commitFailure=true;}
 expect(commitFailure&&!strict,"injected final bridge loss cannot strand a pre-released owned Strict block");
 events.clear();bool refused=false;try{prepareUninstallProtection([&]{events.push_back("stop");},[&]{nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"exact-own-only",L"synthetic",24);},[&]{events.push_back("publish");});}catch(const NativeFailure&){refused=true;}
 expect(refused&&events==std::vector<std::string>{"stop"},"failed narrow release refuses preparation before MSI may remove its final trusted cleaner");
}
struct UninstallProcessFixture {
 mutable ULONGLONG time{};
 ULONGLONG imageAvailableAt{};
 std::optional<std::wstring> imagePath;
 std::optional<ULONGLONG> exitsAt;
 mutable std::vector<DWORD> waits;

 ULONGLONG now() const {return time;}
 std::optional<std::wstring> image(HANDLE process) const {
  expect(process==INVALID_HANDLE_VALUE,"query uses the retained test handle");
  return time>=imageAvailableAt?imagePath:std::nullopt;
 }
 bool waitForExit(HANDLE process,DWORD timeout) const {
  expect(process==INVALID_HANDLE_VALUE,"wait uses the retained test handle");
  waits.push_back(timeout);
  time+=timeout;
  if(!exitsAt||*exitsAt>time)return false;
  time=*exitsAt;
  return true;
 }
};
void uninstallProcessRetirementRegressions(){
 const std::wstring expected=L"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe";
 const auto wait=[&](const UninstallProcessFixture& process,ULONGLONG deadline){
  waitUninstallAgentProcess(INVALID_HANDLE_VALUE,expected,deadline,process);
 };
 UninstallProcessFixture exiting{.exitsAt=170};
 wait(exiting,500);
 expect(exiting.time==170&&exiting.waits==std::vector<DWORD>{100,100},"unverifiable retiring process exits within the verification window");
 UninstallProcessFixture foreign{.imageAvailableAt=100,.imagePath=L"D:\\Other\\DevourVpnAgent.exe"};
 wait(foreign,500);
 expect(foreign.waits==std::vector<DWORD>{100},"once a foreign same-name process is verified no further wait is allowed");
 foreign.imageAvailableAt=0;foreign.time=0;foreign.waits.clear();
 wait(foreign,500);
 expect(foreign.waits.empty(),"already verified foreign process is never waited on");
 UninstallProcessFixture owned{.imageAvailableAt=100,.imagePath=expected,.exitsAt=350};
 constexpr ULONGLONG sharedDeadline=500;
 wait(owned,sharedDeadline);
 expect(owned.time==350&&owned.waits==std::vector<DWORD>{100,400},"verification then owned process retirement spend one budget");
 UninstallProcessFixture unknown{.time=owned.time};
 bool unverifiedTimeout=false;
 try{wait(unknown,sharedDeadline);}catch(const NativeFailure& failure){
  unverifiedTimeout=failure.code==L"RB_MSI_PROCESS_TIMEOUT"&&failure.operation==L"VerifyUninstallAgentProcess"&&failure.error==ERROR_TIMEOUT;
 }
 expect(unverifiedTimeout&&unknown.time==sharedDeadline&&unknown.waits==std::vector<DWORD>{100,50,0},"unverified second process shares the deadline and reports only a timeout");
 UninstallProcessFixture stuck{.imagePath=expected};
 bool ownedTimeout=false;
 try{wait(stuck,sharedDeadline);}catch(const NativeFailure& failure){
  ownedTimeout=failure.code==L"RB_MSI_PROCESS_TIMEOUT"&&failure.operation==L"WaitUninstallAgentProcessExit"&&failure.error==ERROR_TIMEOUT;
 }
 expect(ownedTimeout&&stuck.waits==std::vector<DWORD>{500,0},"verified owned process that remains active reports a bounded exit timeout");
}
void uninstallCleanupDebtRegressions(){
 const std::string attempt="00000000-0000-4000-8000-000000000001";
 nlohmann::json debt{{"magic","RBUNINSTALLDEBT1"},{"attempt",attempt},{"state","COMPLETE"},
  {"services_remaining",nlohmann::json::array()},{"registry_remaining",false},{"recovery_pending",false},{"files_pending",false}};
 expect(matchesUninstallCleanupDebt(debt,attempt,true),"legacy seven-field cleanup debt is still accepted");
 debt["sign_in_pending"]=false;
 expect(!matchesUninstallCleanupDebt(debt,attempt,true),"partial sign-in cleanup schema is refused");
 debt["sign_in_detail"]="";
 expect(matchesUninstallCleanupDebt(debt,attempt,true),"current nine-field PowerShell completion is accepted");
 debt["files_pending"]=true;
 expect(!matchesUninstallCleanupDebt(debt,attempt,true),"file debt cannot certify complete cleanup");
 debt["state"]="PENDING";
 expect(matchesUninstallCleanupDebt(debt,attempt,false)&&!matchesUninstallCleanupDebt(debt,attempt,true),"pending file debt is recognized without claiming completion");
 debt["files_pending"]=false;debt["state"]="COMPLETE";debt["sign_in_pending"]=true;
 expect(!matchesUninstallCleanupDebt(debt,attempt,true),"pending sign-in cleanup cannot certify complete cleanup");
 debt["sign_in_pending"]=false;debt["network_pending"]=false;
 expect(!matchesUninstallCleanupDebt(debt,attempt,true),"partial network cleanup schema is refused");
 debt["nrpt_pending"]=false;
 expect(matchesUninstallCleanupDebt(debt,attempt,true),"explicitly clean network and NRPT can certify completion");
 for(const auto* field:{"network_pending","nrpt_pending"}){
  debt[field]=true;
  expect(!matchesUninstallCleanupDebt(debt,attempt,true),"outstanding network or NRPT debt cannot certify completion");
  debt["state"]="PENDING";
  expect(matchesUninstallCleanupDebt(debt,attempt,false)&&!matchesUninstallCleanupDebt(debt,attempt,true),"retained network or NRPT debt preserves the irreversible boundary without claiming completion");
  debt["state"]="COMPLETE";debt[field]=false;
 }
}
void nativeConsoleTailRegressions(const std::wstring& executable){
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 for(const DWORD budget:{2000U,30U}){
  Handle job;job.h=CreateJobObjectW(nullptr,nullptr);expect(job.h!=nullptr,"isolated inert fixture job");
  const auto eventName=L"Local\\DevourConsoleTailFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(budget);Handle release;release.h=CreateEventW(nullptr,TRUE,FALSE,eventName.c_str());expect(release.h!=nullptr&&GetLastError()!=ERROR_ALREADY_EXISTS,"fresh tail fixture event");
  std::wstring command=quoteArgument(executable)+L" --parent "+quoteArgument(eventName);STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION process{};
  expect(CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW|CREATE_SUSPENDED,nullptr,nullptr,&startup,&process)!=FALSE,"valid hidden console stub starts without error UI");
  Handle child;child.h=process.hProcess;Handle thread;thread.h=process.hThread;
  expect(AssignProcessToJobObject(job.h,child.h)!=FALSE,"console fixture is assigned before execution");expect(ResumeThread(thread.h)!=static_cast<DWORD>(-1),"console fixture resumes");
  // Observe parent 0 before testing the shared production job drain boundary.
  expect(WaitForSingleObject(child.h,2000)==WAIT_OBJECT_0,"console parent exits normally");DWORD exit{};expect(GetExitCodeProcess(child.h,&exit)&&exit==0,"console parent exit 0");
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};expect(QueryInformationJobObject(job.h,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr)&&accounting.ActiveProcesses!=0,"real 200ms console tail remains after parent exit");
  expect(SetEvent(release.h)!=FALSE,"200ms child tail starts after observed parent exit");
  DWORD error{};const auto begin=GetTickCount64();const bool terminal=waitNativeProcessTree(child.h,job.h,begin+budget,error);
  expect(terminal==(budget==2000)&&error==0,"successful parent + 200ms child drains within total budget; short budget retains pending without killing");
  expect(GetTickCount64()-begin<budget+300,"drain respects the same overall wait budget");
  expect(waitNativeProcessTree(child.h,job.h,GetTickCount64()+2000,error),"timed-out inert tail survives and naturally drains after foreground return");
 }
}
int main(int argc,char** argv){try{
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
 if(argc==4&&std::string_view(argv[1])=="--create-log-fixture"){
  guardTestProgramFiles=wide(argv[2]);requireAttemptLog(argv[3]);expect(guardLog(argv[3],L"SyntheticFailure",L"C:\\fixture\\Агент.exe",ERROR_ACCESS_DENIED,L"FixtureRetained"),"guard fixture log flush");return 0;
 }
 if(argc==3&&std::string_view(argv[1])=="--native-console-tail"){nativeConsoleTailRegressions(wide(argv[2]));return 0;}
 if(argc==3 && std::string_view(argv[1])=="--decode-attempt"){
  std::ifstream file(argv[2],std::ios::binary);const std::string bytes((std::istreambuf_iterator<char>(file)),{});
  if(!file || bytes.size()>4096)throw std::runtime_error("bounded attempt input unavailable");
  std::wcout<<decodeInstallFailureBytes(bytes)<<L'\n';return 0;
 }

 pinnedMsiRepinRegressions();nativeOperationDebtRegressions();legacyNativeCensusRegressions();uninstallPolicyAndCandidateRegressions();uninstallMissingImageAndProtectionRegressions();
 uninstallProcessRetirementRegressions();uninstallCleanupDebtRegressions();

 expect(decodeInstallFailureBytes("{\"magic\":\"RBINSTALLRESULT1\",\"code\":\"RB_NOT_A_REAL_REASON\",\"bootstrap_reason\":8}")==L"RB_INSTALL_SCRIPT_FAILED","unknown syntactically valid diagnostic code refused");
 expect(decodeInstallFailureBytes("{\"magic\":\"RBINSTALLRESULT1\",\"code\":\"RB_AGENT_START_FAILED\",\"bootstrap_reason\":8}")==L"RB_AGENT_START_FAILED/RB_BOOT_USER_SCOPES","actual native failure reporter carries service subreason");
 for(const auto* reason:{"-1","16","999","8,\"bootstrap_reason\":1","\"8\""}){
  const auto bytes=std::string("{\"magic\":\"RBINSTALLRESULT1\",\"code\":\"RB_AGENT_START_FAILED\",\"bootstrap_reason\":")+reason+"}";
  expect(decodeInstallFailureBytes(bytes)==L"RB_INSTALL_SCRIPT_FAILED","invalid bootstrap evidence refused");
 }
 const std::string terminal="{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_AGENT_ADMISSION\",\"bootstrap_reason\":15}";
 const auto rollbackDetails=provisionerFailureDetails(terminal+"\n"+nlohmann::json{{"magic","RBINSTALLAUX1"},{"failure_cleanup_details",{{"operation","RestorePreviousInstallation"},{"exception_type","System.Management.Automation.RuntimeException"},{"message","Adapter GUID must be canonical 8-4-4-4-12 hex: ''"},{"win32_error",1},{"untrusted_payload","must not be copied"}}}}.dump());
 expect(rollbackDetails.size()==1,"rollback process exit keeps real protected exception despite redirected stdout");
 const auto rollbackProjection=nlohmann::json::parse(rollbackDetails[0]);
 expect(rollbackProjection["operation"]=="RestorePreviousInstallation"&&rollbackProjection["win32_error"]==1&&rollbackProjection["message"]=="Adapter GUID must be canonical 8-4-4-4-12 hex: ''"&&!rollbackProjection.contains("untrusted_payload"),"only bounded typed rollback fields reach MSI/guard diagnostics");
 expect(provisionerFailureDetails(terminal+"\n{\"magic\":1,\"failure_details\":{\"message\":\"ignored\"}}").empty(),"malformed auxiliary magic is ignored without replacing primary");
 expect(provisionerFailureDetails(terminal+"\n"+nlohmann::json{{"magic","RBINSTALLAUX1"},{"failure_details",{{"message","line1\nline2"}}}}.dump()).empty(),"control characters cannot inject MSI diagnostic lines");
 expect(provisionerFailureDetails(std::string(4097,'x')).empty(),"diagnostic read remains bounded");
 for(const auto* command:{"--remove-owned-wfp-policy","--remove-legacy-owned-wfp-policy","--remove-owned-network-policy"}){
  for(const std::int64_t exit:{-2147483648LL,-1LL,0LL,24LL,2147483647LL}){
   const auto details=provisionerFailureDetails(terminal+"\n"+nlohmann::json{{"magic","RBINSTALLAUX1"},{"failure_cleanup_details",{{"native_command",command},{"native_exit_code",exit}}}}.dump());
   expect(details.size()==1,"fixed maintenance command and int32 exit survive stdout NUL");
   const auto projected=nlohmann::json::parse(details[0]);
   expect(projected["native_command"]==command&&projected["native_exit_code"]==exit,"MSI carries exact bounded maintenance exit including failure 24");
  }
 }
 for(const auto& badExit:{nlohmann::json("24"),nlohmann::json(24.0),nlohmann::json(true),nlohmann::json(-2147483649LL),nlohmann::json(2147483648ULL),nlohmann::json(18446744073709551615ULL)}){
  const auto details=provisionerFailureDetails(terminal+"\n"+nlohmann::json{{"magic","RBINSTALLAUX1"},{"failure_details",{{"native_command","--remove-owned-wfp-policy"},{"native_exit_code",badExit}}}}.dump());
  expect(details.size()==1&&!nlohmann::json::parse(details[0]).contains("native_exit_code"),"ill-typed or out-of-int32 maintenance exit is omitted");
 }
 for(const auto* badCommand:{"--prepare-protection-uninstall","--remove-legacy-owned-wfp-policy --other","--REMOVE-OWNED-WFP-POLICY","powershell.exe","--remove-owned-wfp-policy\nspoof"}){
  const auto details=provisionerFailureDetails(terminal+"\n"+nlohmann::json{{"magic","RBINSTALLAUX1"},{"failure_details",{{"native_command",badCommand},{"native_exit_code",24}}}}.dump());
  expect(details.size()==1&&!nlohmann::json::parse(details[0]).contains("native_command"),"only exact fixed owned policy maintenance verbs enter MSI");
 }
 expect(decodeInstallFailureBytes(terminal)==L"RB_AGENT_ADMISSION/RB_BOOT_SCOPE_RECEIPT","typed terminal pair");
 expect(decodeInstallFailureBytes("{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_CLIENT_REBOOT_REQUIRED\",\"bootstrap_reason\":0}")==L"RB_CLIENT_REBOOT_REQUIRED","pending GUI replacement preserves reboot advice code");
 expect(installFailureAdvice(L"RB_CLIENT_REBOOT_REQUIRED").find(L"Перезагрузите")!=std::wstring::npos,"public reboot advice");
 const auto desktopWaitAdvice = devour::installer::plainInstallFailure(L"RB_DESKTOP_UPDATE_STOP_PENDING");
 expect(desktopWaitAdvice.starts_with(L"Devour is still disconnecting.") &&
  desktopWaitAdvice.find(L"\n\nDevour")!=std::wstring::npos,"desktop handoff timeout has English followed by Russian advice");
 expect(desktopWaitAdvice.find(L"Дождитесь")!=std::wstring::npos &&
  desktopWaitAdvice.find(L"Перезагрузите")==std::wstring::npos,"desktop handoff timeout tells the user to wait and retry");
 expect(installFailureAdvice(L"RB_CUTOVER_STOP").find(L"Перезагрузите")!=std::wstring::npos,"blocked native image gets reboot advice");
 expect(installFailureAdvice(L"RB_OWNER_SCOPE")!=installFailureAdvice(L"RB_INSTALL_SCRIPT_FAILED")&&
  installFailureAdvice(L"RB_CUTOVER_RECEIPT")!=installFailureAdvice(L"RB_INSTALL_SCRIPT_FAILED"),"scope, receipt and script failures must have distinct plain advice");
 for(const auto* code:{L"RB_OWNER_SCOPE",L"RB_CUTOVER_RECEIPT",L"RB_INSTALL_SCRIPT_FAILED",L"RB_CLIENT_REBOOT_REQUIRED"})
  expect(!devour::installer::installRetryIsUseful(code,1603),"terminal refusal cannot invite an immediate blind retry");
 const std::string ownAttempt="00000000-0000-4000-8000-000000000001",ownRoot="C:\\ProgramData\\DevourAgent";
 nlohmann::json terminalCleanup{{"magic","RBMSITXN1"},{"attempt",ownAttempt},{"root",ownRoot},{"phase","Committed"}};
 expect(terminalTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot),"own committed cleanup eligibility");
 for(const auto* phase:{"Prepared","Provisioned","RollbackPending","Unknown"}){terminalCleanup["phase"]=phase;expect(!terminalTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot),"incomplete/unknown rollback authority must survive cleanup");}
 terminalCleanup["phase"]="RolledBack";expect(terminalTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot),"own terminal rollback cleanup eligibility");
 expect(!obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot,false,true)&&
  obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot,true,false),"terminal authority is retained until its age limit");
 terminalCleanup["phase"]="RollbackPending";terminalCleanup["incoming_agent_sha256"]=std::string(64,'a');
 expect(!obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot,true,false)&&
  !obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot,false,true)&&
  obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,ownRoot,true,true),"old pending rollback requires both age and a newer verified commit");
 expect(!obsoleteTransactionForCleanup(terminalCleanup,"00000000-0000-4000-8000-000000000002",ownRoot,true,true)&&
  !obsoleteTransactionForCleanup(terminalCleanup,ownAttempt,"C:\\foreign",true,true),"foreign pending rollback is never aged out");
 terminalCleanup["phase"]="RolledBack";
 expect(!terminalTransactionForCleanup(terminalCleanup,"00000000-0000-4000-8000-000000000002",ownRoot)&&!terminalTransactionForCleanup(terminalCleanup,ownAttempt,"C:\\foreign"),"foreign attempt/root survives terminal cleanup");
 expect(decodeInstallFailureBytes(terminal+"\n{broken auxiliary")==L"RB_AGENT_ADMISSION/RB_BOOT_SCOPE_RECEIPT","auxiliary corruption cannot replace primary");
 for(const auto* invalid:{"{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"PENDING\"}","{\"magic\":\"RBINSTALLRESULT1\",\"code\":\"RB_INSTALL_BEGIN\",\"bootstrap_reason\":0}","{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_AGENT_START_FAILED\"}","{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_AGENT_START_FAILED\",\"bootstrap_reason\":}","{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_AGENT_START_FAILED\",\"bootstrap_reason\":0"})
  expect(decodeInstallFailureBytes(invalid)==L"RB_INSTALL_SCRIPT_FAILED","pending/incomplete typed pair is never precise");
 expect(descriptor(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"),"protected script leaf");
 expect(!descriptor(L"O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"),"user owner");
 for(auto right:{L"FW",L"GA",L"WD",L"WO",L"SD",L"0x40",L"0x2",L"0x4",L"0x10",L"0x100"}){
  auto text=std::wstring(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;")+right+L";;;BU)";
  expect(!descriptor(text.c_str()),"untrusted script mutation right");
 }
 expect(!descriptor(L"O:BAG:BAD:NO_ACCESS_CONTROL"),"null DACL");
 expect(!descriptor(L"O:BAG:BAD:P"),"empty DACL");
 expect(!descriptor(L"G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"),"missing owner");
 expect(descriptor(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;SD;;;BU)",true,true),"proved immutable volume root exception");
 expect(!descriptor(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x40;;;BU)",true,true),"volume root DELETE_CHILD");
 expect(!descriptor(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;WD;;;BU)",true,true),"volume root WRITE_DAC");
 for(auto sid:{L"S-1-5-18",L"S-1-5-32-544",L"S-1-12-1-0-0-0-0",L"S-1-5-21-0-2-3-1001",L"S-1-5-21-1-2-3-1001 -bad"})expect(!userSid(sid),"unsafe MSI SID scalar");
 expect(userSid(L"S-1-5-21-1-2-3-1001")&&userSid(L"S-1-12-1-0-0-1-0"),"canonical individual SID");
 const auto ours=version(L"0.3.48");const UpgradePolicy production{true,false};
 expect(classifyRelatedProduct(version(L"0.3.45"),ours,false,production)==RelatedProduct::Upgrade,"lower different product upgrade");
 expect(classifyRelatedProduct(ours,ours,false,production)==RelatedProduct::Upgrade,"retained equal version different ProductCode upgrade");
 expect(classifyRelatedProduct(version(L"0.3.49"),ours,false,production)==RelatedProduct::Downgrade,"strictly higher different product downgrade");
 expect(classifyRelatedProduct(ours,ours,true,production)==RelatedProduct::Repair,"same ProductCode repair must not enter upgrade lists");
 expect(classifyRelatedProduct(ours,ours,false,UpgradePolicy{false,true})==RelatedProduct::Downgrade,"exclusive immutable policy");
 expect(classifyRelatedProduct(ours,ours,false,UpgradePolicy{false,false})==RelatedProduct::Unmatched,"excluded equality");
 expect(needsEarlyUpgradeRelocation(version(L"0.3.46"),version(L"0.7.6")),"legacy cached removal still requires early relocation");
 for(const auto* previous:{L"0.6.11",L"0.7.0",L"0.7.1",L"0.7.2",L"0.7.3",L"0.7.4",L"0.7.5"})expect(!needsEarlyUpgradeRelocation(version(previous),version(L"0.7.6")),"forward canonical upgrade must provision once after cached removal");
 expect(needsEarlyUpgradeRelocation(version(L"0.7.6"),version(L"0.7.6")),"equal-version replacement cannot assume a new service binary");
 expect(std::wstring(secondSequenceLiteral(L""))==L"absent"&&std::wstring(secondSequenceLiteral(L"0"))==L"0"&&std::wstring(secondSequenceLiteral(L"1"))==L"1","fixed valid SECONDSEQUENCE literals");
 for(const auto* raw:{L"01",L"true",L"junk\r\nFORGED_INFO",L" 1"})expect(std::wstring(secondSequenceLiteral(raw))==L"invalid","raw public property reached native INFO");
 std::cout<<"[PASS] production MSI uninstall policy/dispatch/candidate selection, protected descriptors and target-SID predicates; inert fixtures only\n";return 0;
}catch(const NativeFailure& e){std::wcerr<<L"[FAIL] "<<e.code<<L"; "<<e.operation<<L"; "<<e.path<<L"; Win32="<<e.error<<L'\n';return 1;}
 catch(const std::exception& e){std::cerr<<"[FAIL] "<<e.what()<<'\n';return 1;}}
