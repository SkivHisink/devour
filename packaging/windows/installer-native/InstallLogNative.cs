using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
public static class DevourInstallLogNative {
 [StructLayout(LayoutKind.Sequential)] struct SA{public int size;public IntPtr sd;public int inherit;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string p,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr t);
 [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateProtectedFile(string p,uint access,uint share,ref SA sa,uint creation,uint flags,IntPtr t);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateDirectoryW(string p,ref SA sa);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,byte[] b,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern uint GetDriveTypeW(string root);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,IntPtr name,uint count,out uint serial,out uint max,out uint flags,System.Text.StringBuilder fs,uint fsCount);
 [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h,int type,uint flags,IntPtr o,IntPtr g,IntPtr d,IntPtr s,out IntPtr sd);
 [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint rev,out IntPtr sd,out uint n);
 [StructLayout(LayoutKind.Sequential)] struct LsaAttributes{public uint Length;public IntPtr RootDirectory,ObjectName;public uint Attributes;public IntPtr SecurityDescriptor,SecurityQualityOfService;}
 [StructLayout(LayoutKind.Sequential)] struct LsaString{public ushort Length,MaximumLength;public IntPtr Buffer;}
 [StructLayout(LayoutKind.Sequential)] struct LsaDomain{public LsaString Name,DnsDomainName,DnsForestName;public Guid DomainGuid;public IntPtr Sid;}
 [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system,ref LsaAttributes attributes,uint access,out IntPtr policy);
 [DllImport("advapi32.dll")] static extern uint LsaQueryInformationPolicy(IntPtr policy,int information,out IntPtr result);
 [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr policy);
 [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr result);
 static string ObserveDomainAdministrators(){IntPtr policy=IntPtr.Zero,raw=IntPtr.Zero;try{var attributes=new LsaAttributes();attributes.Length=(uint)Marshal.SizeOf(typeof(LsaAttributes));if(LsaOpenPolicy(IntPtr.Zero,ref attributes,1,out policy)!=0||LsaQueryInformationPolicy(policy,12,out raw)!=0||raw==IntPtr.Zero)return null;var domain=(LsaDomain)Marshal.PtrToStructure(raw,typeof(LsaDomain));if(domain.Sid==IntPtr.Zero)return null;string sid=new SecurityIdentifier(domain.Sid).Value;return sid.StartsWith("S-1-5-21-",StringComparison.Ordinal)&&sid.Split('-').Length==7?sid+"-512":null;}catch{return null;}finally{if(raw!=IntPtr.Zero)LsaFreeMemory(raw);if(policy!=IntPtr.Zero)LsaClose(policy);}}
 static readonly string DomainAdministrators=ObserveDomainAdministrators();
 public static string JoinedDomainAdministratorsSid { get { return DomainAdministrators; } }
 static bool Trusted(string s,bool ancestor=false){return s=="S-1-5-18"||s=="S-1-5-32-544"||s=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"||(ancestor&&DomainAdministrators!=null&&s==DomainAdministrators);}
 static IOException IoFailure(string operation,string path,int error,string message){
  string detail=message+" (operation="+operation+", Win32="+error.ToString(System.Globalization.CultureInfo.InvariantCulture)+(error==0?"; policy/managed refusal without a native error":"")+", path="+path+")";
  var native=new System.ComponentModel.Win32Exception(error,detail);var failure=new IOException(detail,native);
  native.Data["DevourNativeIoPath"]=path;native.Data["DevourNativeIoOperation"]=operation;
  failure.Data["DevourNativeIoPath"]=path;failure.Data["DevourNativeIoOperation"]=operation;return failure;
 }
 static int ManagedNativeError(Exception error){return (unchecked((uint)error.HResult)&0xFFFF0000U)==0x80070000U?(error.HResult&0xFFFF):0;}
 static SafeFileHandle ProtectedFile(string path,uint mode){IntPtr sd;uint n;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",1,out sd,out n))throw IoFailure("ConvertStringSecurityDescriptorToSecurityDescriptorW",path,Marshal.GetLastWin32Error(),"Log file descriptor unavailable");try{var sa=new SA();sa.size=Marshal.SizeOf(typeof(SA));sa.sd=sd;var h=CreateProtectedFile(path,0xC0020080,1,ref sa,mode,0x00200000,IntPtr.Zero);if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();throw IoFailure("CreateFileW",path,error,"Protected log file open refused");}return h;}finally{LocalFree(sd);}}
 static readonly string[] Codes={"RB_INSTALL_OK","RB_INSTALL_FAILED","RB_PROVISION_FAILED","RB_ACCOUNT_NOT_INDIVIDUAL","RB_ACCOUNT_PROOF_CORRUPT","RB_TARGET_USER_REQUIRED","RB_TARGET_USER_INVALID","RB_INSTALL_NOT_ACKNOWLEDGED","RB_INSTALL_LOG_UNSAFE","RB_CUTOVER_PREFLIGHT","RB_PREFLIGHT_BOOTSTRAP","RB_CUTOVER_RECEIPT","RB_CUTOVER_STOP","RB_CUTOVER_OWNED_CLEANUP","RB_CUTOVER_HELPER_REMOVE","RB_CUTOVER_AGENT_COPY","RB_CUTOVER_REGISTRY","RB_CUTOVER_HISTORY","RB_CUTOVER_SCM","RB_AGENT_START_FAILED","RB_AGENT_IMAGE_ACCESS","RB_AGENT_ADMISSION","RB_OPENVPN_CANDIDATE","RB_OPENVPN_EXISTING_REQUIRED","RB_OPENVPN_INSTALL_FAILED","RB_OPENVPN_VERIFY_FAILED","RB_OPENVPN_ADAPTER_REFUSED","RB_OPENVPN_INTENT","RB_PREFLIGHT_SCRATCH","RB_CLIENT_REBOOT_REQUIRED"};
 static string Field(string json,string key){var m=System.Text.RegularExpressions.Regex.Matches(json,"\""+System.Text.RegularExpressions.Regex.Escape(key)+"\":\"([^\"]*)\"");return m.Count==1?m[0].Groups[1].Value:"";}
 static string Pair(string json){
  if(!json.StartsWith("{")||!json.EndsWith("}"))throw new IOException("Incomplete attempt record");
  if(Field(json,"magic")!="RBINSTALLRESULT1")throw new IOException("Unknown attempt record");
  string state=Field(json,"state"),code=Field(json,"code");
  if(state=="PENDING"&&json=="{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"PENDING\"}")return "";
  if(state==""&&code=="RB_INSTALL_BEGIN")return ""; // old pending only
  if(state!=""&&state!="TERMINAL")throw new IOException("Unknown attempt state");
  if(Array.IndexOf(Codes,code)<0)throw new IOException("Unknown terminal code");
  var m=System.Text.RegularExpressions.Regex.Matches(json,"\"bootstrap_reason\":([0-9]+)");int reason;
  if(m.Count!=1||!int.TryParse(m[0].Groups[1].Value,out reason)||reason<0||reason>15)throw new IOException("Invalid terminal reason");
  if(code=="RB_INSTALL_OK"&&reason!=0)throw new IOException("Success cannot carry a bootstrap failure reason");
  string number=reason.ToString(System.Globalization.CultureInfo.InvariantCulture);
  if(state=="TERMINAL"&&json!="{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\""+code+"\",\"bootstrap_reason\":"+number+"}")throw new IOException("Noncanonical terminal");
  return code+"/"+number;
 }
 static bool VolumeRoot(string p,SafeFileHandle h){uint serial,max,flags;var fs=new System.Text.StringBuilder(32);byte[] id=new byte[24];if(p.Length!=3||p[1]!=':'||p[2]!='\\'||GetDriveTypeW(p)!=3)return false;if(!GetVolumeInformationByHandleW(h,IntPtr.Zero,0,out serial,out max,out flags,fs,32))throw IoFailure("GetVolumeInformationByHandleW",p,Marshal.GetLastWin32Error(),"Log volume identity unavailable");if(fs.ToString()!="NTFS")return false;if(!GetFileInformationByHandleEx(h,18,id,24))throw IoFailure("GetFileInformationByHandleEx",p,Marshal.GetLastWin32Error(),"Log volume file identity unavailable");return (BitConverter.ToUInt64(id,8)&0x0000FFFFFFFFFFFFUL)==5UL&&BitConverter.ToUInt64(id,16)==0;}
 static void Check(SafeFileHandle h,string path,bool parent,bool immutable=false){
  if(h.IsInvalid)throw IoFailure("CreateFileW",path,Marshal.GetLastWin32Error(),"Unsafe log path open");byte[] tag=new byte[8];
  if(!GetFileInformationByHandleEx(h,9,tag,8))throw IoFailure("GetFileInformationByHandleEx",path,Marshal.GetLastWin32Error(),"Log path attributes unavailable");
  if((BitConverter.ToUInt32(tag,0)&0x400)!=0)throw IoFailure("CheckLogPolicy",path,0,"Reparse log path policy refusal");
  IntPtr raw;uint securityError=GetSecurityInfo(h,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out raw);if(securityError!=0)throw IoFailure("GetSecurityInfo",path,unchecked((int)securityError),"Log ACL unavailable");
  try{byte[] data=new byte[GetSecurityDescriptorLength(raw)];Marshal.Copy(raw,data,0,data.Length);var sd=new RawSecurityDescriptor(data,0);
   if(!Trusted(sd.Owner.Value,parent)||sd.DiscretionaryAcl==null||sd.DiscretionaryAcl.Count==0)throw IoFailure("CheckLogPolicy",path,0,"Unsafe log owner/ACL policy refusal; SID="+sd.Owner.Value+"; mask=0x00080000");
   foreach(GenericAce a in sd.DiscretionaryAcl){if((a.AceFlags&AceFlags.InheritOnly)!=0)continue;var c=a as CommonAce;if(c==null)throw IoFailure("CheckLogPolicy",path,0,"Unsupported log ACE policy refusal");if(c.AceQualifier!=AceQualifier.AccessAllowed||Trusted(c.SecurityIdentifier.Value,parent))continue;
    uint mask=unchecked((uint)c.AccessMask);uint writes=immutable?0x500C0040U:(parent?0x500D0040U:0x500D0156U);if((mask&writes)!=0)throw IoFailure("CheckLogPolicy",path,0,"Writable log boundary policy refusal; SID="+c.SecurityIdentifier.Value+"; mask=0x"+mask.ToString("X8",System.Globalization.CultureInfo.InvariantCulture));}
  }finally{LocalFree(raw);}
 }
 public static bool IsOwnedLogLeafName(string name){Guid id;return name!=null&&Path.GetFileName(name)==name&&Guid.TryParseExact(Path.GetFileNameWithoutExtension(name),"D",out id)&&String.Equals(Path.GetExtension(name),".json",StringComparison.Ordinal);}
 static bool AttemptPrefix(string name,string suffix){Guid id;return name.EndsWith(suffix,StringComparison.Ordinal)&&name.Length==36+suffix.Length&&Guid.TryParseExact(name.Substring(0,36),"D",out id)&&id!=Guid.Empty&&name.Substring(0,36)==id.ToString("D");}
 static string ReadPrevious(string path,int bound){
  using(var h=CreateFileW(path,0x80020000,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(h,path,false);using(var f=new FileStream(h,FileAccess.Read)){if(f.Length>bound)throw IoFailure("CheckLogPolicy",path,0,"Previous log bound");byte[] bytes=new byte[(int)f.Length];if(f.Read(bytes,0,bytes.Length)!=bytes.Length)throw new IOException("Previous log incomplete");return new System.Text.UTF8Encoding(false,true).GetString(bytes);}}
 }
 static void ValidatePreviousLeaf(string path){
  string name=Path.GetFileName(path);
  if(AttemptPrefix(name,".guard.jsonl")){
   string value=ReadPrevious(path,65536);if(value.Length==0)return;
   if(!value.EndsWith("\n",StringComparison.Ordinal))throw new IOException("Incomplete guard record");
   const string token="\"(?:[^\"\\\\\\x00-\\x1F]|\\\\(?:[\"\\\\/bfnrt]|u[0-9a-fA-F]{4}))*\"";
   foreach(string line in value.TrimEnd('\n').Split('\n')){
    if(line=="{\"magic\":\"RBMSIGUARD1\",\"operation\":\"BeginNativeAction\"}")continue;
    if(!System.Text.RegularExpressions.Regex.IsMatch(line,"^\\{\"magic\":\"RBMSIGUARD1\",\"native_error\":[0-9]{1,10},\"operation\":"+token+",\"outcome\":"+token+",\"path\":"+token+"\\}$"))throw new IOException("Unowned guard record");
   }
  }else if(AttemptPrefix(name,".native.json")){
   if(!System.Text.RegularExpressions.Regex.IsMatch(ReadPrevious(path,1024),"^\\{\"code\":\"RB_[A-Z0-9_]{1,96}\",\"magic\":\"RBMSIGUARDRESULT1\"\\}$"))throw new IOException("Unowned native result");
  }else if(IsOwnedLogLeafName(name)){string value=ReadPrevious(path,4096);if(value.Length>0)ValidateRecord(value);}
  else throw IoFailure("CheckLogPolicy",path,0,"Unowned log namespace leaf");
 }
 static void ValidateNativeOperations(string root){
  using(var h=CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(h,root,false);
   foreach(string file in Directory.GetFiles(root)){
    string name=Path.GetFileName(file),magic;
    if(name=="native-operation-v1.json")magic="RBNATIVE1";else if(name=="uninstall-cleanup-debt-v1.json")magic="RBUNINSTALLDEBT1";else throw new IOException("Unowned native operation leaf");
    string value=ReadPrevious(file,4096);Guid attempt;
    if(!value.StartsWith("{")||!value.EndsWith("}")||Field(value,"magic")!=magic||!Guid.TryParseExact(Field(value,"attempt"),"D",out attempt)||attempt==Guid.Empty)throw new IOException("Unowned native operation record");
   }
   foreach(string directory in Directory.GetDirectories(root)){
    string name=Path.GetFileName(directory);Guid attempt;
    if(!name.StartsWith("uninstall-",StringComparison.Ordinal)||!Guid.TryParseExact(name.Substring(10),"D",out attempt)||attempt==Guid.Empty||name!="uninstall-"+attempt.ToString("D"))throw new IOException("Unowned native operation directory");
    using(var d=CreateFileW(directory,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(d,directory,false);
     string journal=Path.Combine(directory,"uninstall-v1.json"),record=ReadPrevious(journal,65536);
     if(Field(record,"magic")!="RBUNINSTALLTXN1"||Field(record,"attempt")!=attempt.ToString("D"))throw new IOException("Unowned uninstall bridge record");
     foreach(string leaf in Directory.GetFiles(directory))if(leaf!=journal)throw new IOException("Unowned uninstall transaction leaf");
     foreach(string bridge in Directory.GetDirectories(directory)){
      if(Path.GetFileName(bridge)!="bridge")throw new IOException("Unowned uninstall bridge directory");
      ValidatePreviousBridge(bridge,record,false);
     }
    }
   }
  }
 }
 static void ValidatePreviousBridge(string directory,string journal,bool bin){
  using(var h=CreateFileW(directory,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(h,directory,false);
   foreach(string path in Directory.GetFiles(directory)){
    string name=Path.GetFileName(path),relative=bin?"bin/"+name:name;
    if(bin?name!="devour-vpn-agent.exe":Array.IndexOf(new string[]{"provision-agent.ps1","devour-install-diagnostics.ps1","devour-user-account.ps1","devour-installer-native.ps1","DevourInstallerNative.dll"},name)<0)throw new IOException("Unowned uninstall bridge leaf");
    string pin=Field(journal,relative);if(!System.Text.RegularExpressions.Regex.IsMatch(pin,"^[a-f0-9]{64}$"))throw new IOException("Unpinned uninstall bridge leaf");
    using(var file=CreateFileW(path,0x80020000,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(file,path,false);using(var stream=new FileStream(file,FileAccess.Read)){if(stream.Length<=0||stream.Length>128L*1024*1024)throw new IOException("Uninstall bridge bound");using(var sha=System.Security.Cryptography.SHA256.Create()){if(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant()!=pin)throw new IOException("Uninstall bridge pin mismatch");}}}
   }
   foreach(string child in Directory.GetDirectories(directory)){if(bin||Path.GetFileName(child)!="bin")throw new IOException("Unowned bridge child");ValidatePreviousBridge(child,journal,true);}
  }
 }
#if DEVOUR_INSTALLER_TEST
 // Compiled only into an isolated fixture assembly. All native ACL/reparse,
 // ancestor, inventory and file checks still execute through the real Write.
 internal static string TestProgramFiles;
#endif
 public static string Write(string id,string json){return Access(id,json,false,false,true);}
 public static string Freeze(string id,string json){return Access(id,json,false,false,false);}
 public static string Append(string id,string json){return Access(id,json,false,true,false);}
 public static string Read(string id){return Access(id,null,true,false,false);}
 public static string CommitSuccess(string id){return Access(id,"{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\"RB_INSTALL_OK\",\"bootstrap_reason\":0}",false,false,false,true);}
 static bool OptionalMetadata(string json){string component=Field(json,"component");return System.Text.Encoding.UTF8.GetByteCount(json)<=(component=="OpenVPN"?1800:768)&&json.StartsWith("{\"magic\":\"RBINSTALLAUX1\",\"optional_component_failure\":{\"component\":")&&json.EndsWith("}}")&&Array.IndexOf(new string[]{"OpenVPN","AmneziaWG","Hysteria2","VLESS"},component)>=0&&Field(json,"component_code")!="RB_INSTALL_OK"&&Array.IndexOf(Codes,Field(json,"component_code"))>=0;}

 public static string ValidateRecord(string value){
  if(value=="")return value;string[] lines=value.Split('\n');bool pending=Pair(lines[0])=="";string checkedValue=lines[0];
  for(int i=1;i<lines.Length;i++){if(pending&&(!OptionalMetadata(lines[i])||i>4))throw new IOException("Unknown pending metadata");checkedValue=MergeMetadata(checkedValue,lines[i]);}
  if(checkedValue!=value)throw new IOException("Noncanonical attempt metadata");return value;
 }
 // Pure transition seam used by the same protected exclusive IO below.
 public static string MergeResult(string old,string json,bool requirePendingSuccess=false){
  string next=Pair(json);if(requirePendingSuccess&&next!="RB_INSTALL_OK/0")throw new IOException("Commit requires success");
  if(old==""){if(requirePendingSuccess)throw new IOException("No admitted pending attempt for commit");return json;}
  ValidateRecord(old);string[] lines=old.Split('\n');string retained=Pair(lines[0]);
  if(retained!=""){if(next==""||next==retained)return old;throw new IOException("Terminal primary conflict");}
  if(requirePendingSuccess&&lines[0]!="{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"PENDING\"}")throw new IOException("Commit requires a canonical pending attempt");
  // Only bounded display-only optional details may wait beside PENDING.
  for(int i=1;i<lines.Length;i++){if(!OptionalMetadata(lines[i]))throw new IOException("Unknown pending metadata");MergeMetadata(lines[0],lines[i]);}
  if(next=="")return old;
  string result=json;for(int i=1;i<lines.Length;i++)result=MergeMetadata(result,lines[i]);return result;
 }
 // Pure policy seam: callers still perform the unchanged protected-handle IO.
 public static string MergeMetadata(string old,string json){
  if(old=="")throw new IOException("No attempt for metadata");
  bool pending=Pair(old.Split('\n')[0])=="";
  if(!json.StartsWith("{")||!json.EndsWith("}"))throw new IOException("Incomplete attempt record");
  if(Field(json,"magic")!="RBINSTALLAUX1"||json.IndexOf("\"code\"")>=0||json.IndexOf("\"bootstrap_reason\"")>=0||json.IndexOf('\n')>=0)throw new IOException("Invalid metadata");
  if(pending){
   if(!OptionalMetadata(json))throw new IOException("Only optional diagnostics may be queued before commit");
   string[] prior=old.Split('\n');for(int i=1;i<prior.Length;i++){if(!OptionalMetadata(prior[i]))throw new IOException("Unknown pending metadata");if(Field(prior[i],"component")==Field(json,"component"))return old;}if(prior.Length>=5)throw new IOException("Optional component count bound");
  }
  const string detailsPrefix="{\"magic\":\"RBINSTALLAUX1\",\"failure_details\":";
  if(json.StartsWith(detailsPrefix)){
   if(System.Text.Encoding.UTF8.GetByteCount(json)>2200)throw new IOException("Failure details bound");
   // The first protected origin wins, including across parent/child scripts.
   foreach(string line in old.Split('\n'))if(line.StartsWith(detailsPrefix))return old;
  }
  if(Array.IndexOf(old.Split('\n'),json)>=0)return old;
  if(System.Text.Encoding.UTF8.GetByteCount(old)+System.Text.Encoding.UTF8.GetByteCount(json)+1>4096)throw new IOException("Install log bound");
  return old+"\n"+json;
 }
 static string Access(string id,string json,bool readOnly,bool append,bool createRoot,bool requirePendingSuccess=false){
  Guid attempt;if(!Guid.TryParse(id,out attempt))throw new IOException("Invalid attempt id");
  if(!readOnly&&!append)Pair(json); // refuse malformed input before creating a leaf
  string data=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
#if DEVOUR_INSTALLER_TEST
  if(TestProgramFiles!=null)data=TestProgramFiles;
#endif
  string root=Path.Combine(data,"DevourInstallLogs");string activePath=root;var held=new List<SafeFileHandle>();
  try{
   var chain=new List<string>();string cursor=data;while(cursor!=null){chain.Add(cursor);var parent=Directory.GetParent(cursor);cursor=parent==null?null:parent.FullName;}chain.Reverse();
   foreach(string p in chain){activePath=p;var h=CreateFileW(p,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);held.Add(h);if(h.IsInvalid)throw IoFailure("CreateFileW",p,Marshal.GetLastWin32Error(),"Unsafe log ancestor open");Check(h,p,true,VolumeRoot(p,h));}
   if(!createRoot&&!Directory.Exists(root))return null;
   activePath=root;
   bool fresh=false;if(!Directory.Exists(root)){IntPtr sd;uint n;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",1,out sd,out n))throw IoFailure("ConvertStringSecurityDescriptorToSecurityDescriptorW",root,Marshal.GetLastWin32Error(),"Log descriptor unavailable");try{var sa=new SA();sa.size=Marshal.SizeOf(typeof(SA));sa.sd=sd;fresh=CreateDirectoryW(root,ref sa);if(!fresh)throw IoFailure("CreateDirectoryW",root,Marshal.GetLastWin32Error(),"Log namespace creation refused");}finally{LocalFree(sd);}}
   var directory=CreateFileW(root,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);held.Add(directory);Check(directory,root,false);
   string marker=Path.Combine(root,"namespace.marker");activePath=marker;if(!File.Exists(marker)){if(readOnly)throw IoFailure("CheckLogPolicy",marker,0,"Log marker requires installer repair");foreach(string child in Directory.GetDirectories(root)){if(Path.GetFileName(child)!="NativeOperations")throw IoFailure("CheckLogPolicy",child,0,"Unowned log child directory");ValidateNativeOperations(child);}foreach(string existing in Directory.GetFiles(root))ValidatePreviousLeaf(existing);using(var h=ProtectedFile(marker,1)){Check(h,marker,false);using(var f=new FileStream(h,FileAccess.ReadWrite)){byte[] m=System.Text.Encoding.ASCII.GetBytes("RBINSTALLLOG1\n");f.Write(m,0,m.Length);f.Flush(true);}}}
   using(var m=CreateFileW(marker,0x80020000,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(m,marker,false);using(var f=new FileStream(m,FileAccess.Read)){byte[] b=new byte[64];int length=f.Read(b,0,b.Length);if(System.Text.Encoding.ASCII.GetString(b,0,length)!="RBINSTALLLOG1\n")throw IoFailure("CheckLogPolicy",marker,0,"Unowned log namespace policy refusal");}}
   string path=Path.Combine(root,attempt.ToString("D")+".json");activePath=path;
   if(readOnly){
    if(!File.Exists(path))return null;
    using(var h=CreateFileW(path,0x80020000,1,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){Check(h,path,false);using(var f=new FileStream(h,FileAccess.Read)){if(f.Length==0)return null;if(f.Length>4096)throw IoFailure("CheckLogPolicy",path,0,"Install log bound policy refusal");byte[] bytes=new byte[(int)f.Length];int count=f.Read(bytes,0,bytes.Length);if(count!=bytes.Length)throw IoFailure("ReadFile",path,0,"Install log read incomplete without a native error");return ValidateRecord(new System.Text.UTF8Encoding(false,true).GetString(bytes));}}
   }
   using(var h=ProtectedFile(path,(append||requirePendingSuccess)?3U:4U)){Check(h,path,false);using(var f=new FileStream(h,FileAccess.ReadWrite)){
    string old="";
    if(f.Length>4096)throw new IOException("Install log bound");
    if(f.Length>0){byte[] prior=new byte[(int)f.Length];int n=f.Read(prior,0,prior.Length);if(n!=prior.Length)throw new IOException("Incomplete attempt read");old=new System.Text.UTF8Encoding(false,true).GetString(prior,0,n);}
    if(old!="")ValidateRecord(old);
    if(append){
     string merged=MergeMetadata(old,json);if(merged==old)return old;
     f.Position=f.Length;byte[] more=System.Text.Encoding.UTF8.GetBytes(merged.Substring(old.Length));f.Write(more,0,more.Length);f.Flush(true);return merged;
    }
    json=MergeResult(old,json,requirePendingSuccess);if(json==old)return old;
    byte[] bytes=new System.Text.UTF8Encoding(false).GetBytes(json);if(bytes.Length>4096)throw new IOException("Install log bound");f.Position=0;f.SetLength(0);f.Write(bytes,0,bytes.Length);f.Flush(true);
   }}
   return json;
  }catch(IOException error){if(error.Data["DevourNativeIoPath"] is string)throw;throw IoFailure("LogFileIO",activePath,ManagedNativeError(error),error.Message);}
  catch(UnauthorizedAccessException error){throw IoFailure("LogFileIO",activePath,ManagedNativeError(error),error.Message);}
  finally{for(int i=held.Count-1;i>=0;i--)held[i].Dispose();}
 }
}
