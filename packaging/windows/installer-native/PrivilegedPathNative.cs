using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DevourPrivilegedPathNative {
 [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES {public int length;public IntPtr descriptor;public int inherit;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateDirectoryW(string path,ref SECURITY_ATTRIBUTES attributes);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern uint GetDriveTypeW(string root);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,IntPtr name,uint count,out uint serial,out uint max,out uint flags,System.Text.StringBuilder fs,uint fsCount);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafeFileHandle CreateFile(string p,uint a,uint share,IntPtr sa,uint create,uint flags,IntPtr t);
 [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreatePrivateFile(string p,uint a,uint share,ref SECURITY_ATTRIBUTES sa,uint create,uint flags,IntPtr t);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool MoveFileExW(string source,string target,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int cls,byte[] b,uint len);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,ref int value,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandle(SafeFileHandle h,char[] b,uint len,uint flags);
 [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h,int type,uint info,IntPtr o,IntPtr g,IntPtr d,IntPtr s,out IntPtr sd);
 [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr p);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string s,uint revision,out IntPtr sd,out uint size);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetSecurityDescriptorOwner(IntPtr sd,out IntPtr owner,out bool def);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr dacl,out bool def);
 [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle h,int type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
 static System.IO.IOException IoFailure(string operation,string path,int error) {
  string message=operation+" refused; win32="+error.ToString(System.Globalization.CultureInfo.InvariantCulture)+"; path="+path;
  if(error!=0)message+="; "+new System.ComponentModel.Win32Exception(error).Message;
  var native=new System.ComponentModel.Win32Exception(error,message);
  var failure=new System.IO.IOException(message,native);
  failure.Data["DevourNativeIoPath"]=path;failure.Data["DevourNativeIoOperation"]=operation;failure.Data["DevourNativeIoWin32"]=error;
  return failure;
 }
 static Exception ManagedIoFailure(string operation,string path,Exception failure) {
  if(failure.Data.Contains("DevourNativeIoPath"))return failure;
  var native=failure as System.ComponentModel.Win32Exception;
  if(native==null&&!(failure is System.IO.IOException)&&!(failure is UnauthorizedAccessException))return failure;
  int error=native!=null?native.NativeErrorCode:((unchecked((uint)failure.HResult)&0xffff0000U)==0x80070000U?(failure.HResult&0xffff):0);
  var result=IoFailure(operation,path,error);result.Data["DevourNativeIoUnderlyingType"]=failure.GetType().FullName;
  return result;
 }
 // This name is diagnostic only. Authority always comes from the retained
 // handle and the caller's independently checked canonical path.
 static string DiagnosticPath(SafeFileHandle handle) {
  char[] value=new char[32768];uint count=GetFinalPathNameByHandle(handle,value,(uint)value.Length,0);
  return count>0&&count<value.Length?new String(value,0,(int)count):"<held-handle>";
 }
 public static SafeFileHandle Hold(string path,bool directory) {return Hold(path,directory,false);}
 public static SafeFileHandle Hold(string path,bool directory,bool harden) {
  var h=CreateFile(path,directory?(harden?0x000E0080U:0x00020080U):0x80020000U,directory?3U:1U,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
  if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();throw IoFailure("CreateFile(Hold)",path,error);}
  try {
   byte[] tag=new byte[8];if(!GetFileInformationByHandleEx(h,9,tag,8)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(Hold)",path,error);}
   uint attrs=BitConverter.ToUInt32(tag,0);if((attrs&0x400)!=0 || ((attrs&0x10)!=0)!=directory)throw IoFailure("Policy(ReparseOrType)",path,0);
   char[] final=new char[32768];uint n=GetFinalPathNameByHandle(h,final,(uint)final.Length,0);
   if(n==0){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFinalPathNameByHandle(Hold)",path,error);}
   if(n>=final.Length||!String.Equals(new String(final,0,(int)n),"\\\\?\\"+path,StringComparison.OrdinalIgnoreCase))throw IoFailure("Policy(FinalPathMismatch)",path,0);
   return h;
  } catch { h.Dispose();throw; }
 }
 public static void HardenHeld(string path) {
  using(var h=Hold(path,true,true)) {
   IntPtr sd;uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptor("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",1,out sd,out size)){int error=Marshal.GetLastWin32Error();throw IoFailure("ConvertStringSecurityDescriptor(Harden)",path,error);}
   try {IntPtr owner,dacl;bool def,present;
    if(!GetSecurityDescriptorOwner(sd,out owner,out def)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetSecurityDescriptorOwner(Harden)",path,error);}
    if(!GetSecurityDescriptorDacl(sd,out present,out dacl,out def)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetSecurityDescriptorDacl(Harden)",path,error);}
    if(!present||dacl==IntPtr.Zero)throw IoFailure("Policy(HardenDescriptor)",path,0);
    uint status=SetSecurityInfo(h,1,0x80000005U,owner,IntPtr.Zero,dacl,IntPtr.Zero);if(status!=0)throw IoFailure("SetSecurityInfo(Harden)",path,unchecked((int)status));
   } finally {LocalFree(sd);}
  }
 }
 public static bool CreateProtectedFresh(string path) {
  IntPtr sd;uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptor("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",1,out sd,out size)){int error=Marshal.GetLastWin32Error();throw IoFailure("ConvertStringSecurityDescriptor(CreateDirectory)",path,error);}
  try {var attributes=new SECURITY_ATTRIBUTES {length=Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),descriptor=sd};
   if(CreateDirectoryW(path,ref attributes))return true;
   int error=Marshal.GetLastWin32Error();if(error==183)return false;
   throw IoFailure("CreateDirectory",path,error);
  } finally {LocalFree(sd);}
 }
 public static string DirectoryIdentity(string path) {
  return ObjectIdentity(path,true);
 }
 public static string ObjectIdentity(string path,bool directory) {using(var h=Hold(path,directory)){byte[] id=new byte[24];if(!GetFileInformationByHandleEx(h,18,id,24)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(Identity)",path,error);}return Convert.ToBase64String(id);}}
 public static string CreatePrivateScratchDirectory(string path) {if(!CreateProtectedFresh(path))throw IoFailure("Policy(ScratchAlreadyExists)",path,0);using(var h=Hold(path,true)){CheckPrivate(h,true,path);}return ObjectIdentity(path,true);}
 public static void RemovePrivateScratch(string path,string directoryIdentity,string fileIdentity) {
  using(var directory=Hold(path,true)){
   CheckPrivate(directory,true,path);byte[] id=new byte[24];if(!GetFileInformationByHandleEx(directory,18,id,24)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(Scratch)",path,error);}if(Convert.ToBase64String(id)!=directoryIdentity)throw IoFailure("Policy(ScratchDirectoryIdentity)",path,0);
   string file=System.IO.Path.Combine(path,".bootstrap-preflight-v1.json");
   if(System.IO.File.Exists(file)){if(String.IsNullOrEmpty(fileIdentity))throw IoFailure("Policy(UnprovenScratchFile)",file,0);RemovePrivateObject(file,false,fileIdentity);}
  }
  if(System.IO.Directory.GetFileSystemEntries(path).Length==0)RemovePrivateObject(path,true,directoryIdentity);
 }
 // Caller retains the canonical parent chain. Delete the observed object by
 // that same handle, never by a reopened path after an identity comparison.
 public static void RemovePrivateObject(string path,bool directory,string identity) {
  using(var h=CreateFile(path,0x00030080U,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   if(h.IsInvalid){int error=Marshal.GetLastWin32Error();throw IoFailure("CreateFile(RemovePrivateObject)",path,error);}
   CheckPrivate(h,directory,path);byte[] id=new byte[24];if(!GetFileInformationByHandleEx(h,18,id,24)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(Remove)",path,error);}if(Convert.ToBase64String(id)!=identity)throw IoFailure("Policy(RemoveIdentity)",path,0);
   char[] final=new char[32768];uint n=GetFinalPathNameByHandle(h,final,(uint)final.Length,0);if(n==0){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFinalPathNameByHandle(Remove)",path,error);}if(n>=final.Length||!String.Equals(new String(final,0,(int)n),"\\\\?\\"+path,StringComparison.OrdinalIgnoreCase))throw IoFailure("Policy(RemoveFinalPath)",path,0);
   int remove=1;if(!SetFileInformationByHandle(h,4,ref remove,4)){int error=Marshal.GetLastWin32Error();throw IoFailure("SetFileInformationByHandle(Remove)",path,error);}
  }
 }
 static void CheckPrivate(SafeFileHandle handle,bool directory,string path) {
  byte[] tag=new byte[8];if(!GetFileInformationByHandleEx(handle,9,tag,8)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(Private)",path,error);}
  uint attrs=BitConverter.ToUInt32(tag,0);if((attrs&0x400)!=0 || ((attrs&0x10)!=0)!=directory)throw IoFailure("Policy(PrivateTypeOrReparse)",path,0);
  var sd=new System.Security.AccessControl.RawSecurityDescriptor(Security(handle,path),0);
  if(sd.Owner.Value!="S-1-5-18"&&sd.Owner.Value!="S-1-5-32-544")throw IoFailure("Policy(PrivateOwner)",path,0);
  if((sd.ControlFlags&System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0||sd.DiscretionaryAcl==null||sd.DiscretionaryAcl.Count!=2)throw IoFailure("Policy(PrivateDescriptor)",path,0);
  bool sy=false,ba=false;foreach(System.Security.AccessControl.GenericAce raw in sd.DiscretionaryAcl){
   var ace=raw as System.Security.AccessControl.CommonAce;
   if(ace==null||ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed||ace.AccessMask!=0x1f01ff||(ace.AceFlags&System.Security.AccessControl.AceFlags.InheritOnly)!=0)throw IoFailure("Policy(PrivateAce)",path,0);
   if(ace.SecurityIdentifier.Value=="S-1-5-18")sy=true;else if(ace.SecurityIdentifier.Value=="S-1-5-32-544")ba=true;else throw IoFailure("Policy(PrivatePrincipal)",path,0);
  }if(!sy||!ba)throw IoFailure("Policy(PrivateGrants)",path,0);
 }
 public static void WritePrivateAtomic(string path,byte[] bytes,bool replace) {
  string temporary=path+"."+Guid.NewGuid().ToString("N")+".tmp";
  using(var parent=Hold(System.IO.Path.GetDirectoryName(path),true)) {
   CheckPrivate(parent,true,System.IO.Path.GetDirectoryName(path));IntPtr sd;uint size;
   if(!ConvertStringSecurityDescriptorToSecurityDescriptor("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",1,out sd,out size)){int error=Marshal.GetLastWin32Error();throw IoFailure("ConvertStringSecurityDescriptor(PrivateWrite)",path,error);}
   Exception primary=null;string operation="CreateFile(PrivateTemporary)",operationPath=temporary;
   try{var sa=new SECURITY_ATTRIBUTES {length=Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),descriptor=sd};
    using(var h=CreatePrivateFile(temporary,0xc0020000,1,ref sa,1,0x00200000,IntPtr.Zero)){
     if(h.IsInvalid){int error=Marshal.GetLastWin32Error();throw IoFailure(operation,operationPath,error);}CheckPrivate(h,false,temporary);
     using(var f=new System.IO.FileStream(h,System.IO.FileAccess.ReadWrite)){operation="WriteFile(PrivateTemporary)";f.Write(bytes,0,bytes.Length);operation="FlushFileBuffers(PrivateTemporary)";f.Flush(true);}
    }
    operation="MoveFileEx(PrivatePublication)";operationPath=path;
    if(!MoveFileExW(temporary,path,replace?9U:8U)){int error=Marshal.GetLastWin32Error();throw IoFailure(operation,path,error);}
    operation="Policy(PrivatePublicationReadback)";
    using(var h=Hold(path,false)){CheckPrivate(h,false,path);}
   }catch(Exception failure){primary=ManagedIoFailure(operation,operationPath,failure);if(Object.ReferenceEquals(primary,failure))throw;throw primary;}
   finally{
    LocalFree(sd);
    try{if(System.IO.File.Exists(temporary))System.IO.File.Delete(temporary);}
    catch(Exception cleanup){
     var detail=ManagedIoFailure("DeleteFile(PrivateTemporary)",temporary,cleanup);
     if(primary==null)throw detail;
     // A secondary cleanup refusal must never hide the failed publication.
     primary.Data["DevourNativeIoCleanupOperation"]=detail.Data["DevourNativeIoOperation"];
     primary.Data["DevourNativeIoCleanupPath"]=detail.Data["DevourNativeIoPath"];
     primary.Data["DevourNativeIoCleanupWin32"]=detail.Data["DevourNativeIoWin32"];
    }
   }
  }
 }
 public static bool IsImmutableVolumeRoot(string path,SafeFileHandle handle) {
  if(path.Length!=3 || path[1]!=':' || path[2]!='\\' || GetDriveTypeW(path)!=3)return false;
  uint serial,max,flags;var fs=new System.Text.StringBuilder(32);byte[] id=new byte[24];
  // NTFS v3 reserves MFT record5 for the root; reject substituted directories,
  // remote/removable drives and filesystems whose root semantics are unknown.
  if(!GetVolumeInformationByHandleW(handle,IntPtr.Zero,0,out serial,out max,out flags,fs,32)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetVolumeInformationByHandle",path,error);}
  if(fs.ToString()!="NTFS")return false;
  if(!GetFileInformationByHandleEx(handle,18,id,24)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(VolumeRoot)",path,error);}
  return (BitConverter.ToUInt64(id,8)&0x0000FFFFFFFFFFFFUL)==5UL && BitConverter.ToUInt64(id,16)==0UL;
 }
 // This public image is the sole private-namespace leaf with retained user RX.
 // Membership is supplied by the already authenticated canonical policy.
 static string ImageDescriptor(string[] sids) {
  var seen=new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal);
  string result="D:P(A;;FA;;;SY)(A;;FA;;;BA)";
  foreach(string sid in sids){var value=new System.Security.Principal.SecurityIdentifier(sid);
   if(value.Value!=sid||(!sid.StartsWith("S-1-5-21-",StringComparison.Ordinal)&&!sid.StartsWith("S-1-12-1-",StringComparison.Ordinal))||!seen.Add(sid))throw new InvalidOperationException("Retained individual SID refused");
   result+="(A;;0x1200a9;;;"+sid+")";
  }return result;
 }
 public static bool VerifyPublicImageAccess(string path,string[] sids) {
  using(var h=Hold(path,false)){
   byte[] tag=new byte[8];if(!GetFileInformationByHandleEx(h,9,tag,8)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(PublicImage)",path,error);}
   uint attrs=BitConverter.ToUInt32(tag,0);if((attrs&(0x400U|0x10U|0x4000U|0x1000U))!=0)return false;
   var actual=new System.Security.AccessControl.RawSecurityDescriptor(Security(h,path),0);
   var expected=new System.Security.AccessControl.RawSecurityDescriptor(ImageDescriptor(sids));
   if((actual.Owner.Value!="S-1-5-18"&&actual.Owner.Value!="S-1-5-32-544")||
      (actual.ControlFlags&System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0||actual.DiscretionaryAcl==null||actual.DiscretionaryAcl.Count!=expected.DiscretionaryAcl.Count)return false;
   var grants=new System.Collections.Generic.Dictionary<string,int>(StringComparer.Ordinal);
   foreach(System.Security.AccessControl.GenericAce raw in actual.DiscretionaryAcl){var ace=raw as System.Security.AccessControl.CommonAce;
    if(ace==null||ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed||ace.AceFlags!=System.Security.AccessControl.AceFlags.None||grants.ContainsKey(ace.SecurityIdentifier.Value))return false;
    grants.Add(ace.SecurityIdentifier.Value,ace.AccessMask);
   }
   foreach(System.Security.AccessControl.GenericAce raw in expected.DiscretionaryAcl){var ace=(System.Security.AccessControl.CommonAce)raw;int mask;
    if(!grants.TryGetValue(ace.SecurityIdentifier.Value,out mask)||mask!=ace.AccessMask)return false;
   }return true;
  }
 }
 public static void RestorePublicImageAccess(string path,string[] sids) {
  IntPtr sd;uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptor(ImageDescriptor(sids),1,out sd,out size)){int error=Marshal.GetLastWin32Error();throw IoFailure("ConvertStringSecurityDescriptor(PublicImage)",path,error);}
  try {using(var h=CreateFile(path,0x60080U,3,IntPtr.Zero,3,0x00200000,IntPtr.Zero)){
   // Existing public read grants may be lost or stale, but no mutating grant,
   // reparse/type substitution or foreign owner is adopted.
   if(h.IsInvalid){int error=Marshal.GetLastWin32Error();throw IoFailure("CreateFile(RestorePublicImage)",path,error);}
   byte[] tag=new byte[8];if(!GetFileInformationByHandleEx(h,9,tag,8)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetFileInformationByHandleEx(RestorePublicImage)",path,error);}
   if((BitConverter.ToUInt32(tag,0)&(0x400U|0x10U|0x4000U|0x1000U))!=0)throw IoFailure("Policy(PublicImageType)",path,0);
   var old=new System.Security.AccessControl.RawSecurityDescriptor(Security(h,path),0);
   if((old.Owner.Value!="S-1-5-18"&&old.Owner.Value!="S-1-5-32-544")||old.DiscretionaryAcl==null)throw IoFailure("Policy(PublicImageOwner)",path,0);
   foreach(System.Security.AccessControl.GenericAce raw in old.DiscretionaryAcl){var ace=raw as System.Security.AccessControl.CommonAce;
    if(ace==null||ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed)throw IoFailure("Policy(PublicImageAce)",path,0);
    if(ace.SecurityIdentifier.Value!="S-1-5-18"&&ace.SecurityIdentifier.Value!="S-1-5-32-544"&&(ace.AccessMask&unchecked((int)0x500d0156U))!=0)throw IoFailure("Policy(WritablePublicImage)",path,0);
   }
   IntPtr acl;bool present,def;if(!GetSecurityDescriptorDacl(sd,out present,out acl,out def)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetSecurityDescriptorDacl(RestorePublicImage)",path,error);}
   if(!present)throw IoFailure("Policy(PublicImageDescriptor)",path,0);
   uint status=SetSecurityInfo(h,1,0x80000004U,IntPtr.Zero,IntPtr.Zero,acl,IntPtr.Zero);if(status!=0)throw IoFailure("SetSecurityInfo(RestorePublicImage)",path,unchecked((int)status));
  }}finally{LocalFree(sd);}
  if(!VerifyPublicImageAccess(path,sids))throw IoFailure("Policy(PublicImageAccessReadback)",path,0);
 }
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int cls,IntPtr data,uint size,out uint needed);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,System.Text.StringBuilder path,ref uint size);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 [DllImport("advapi32.dll",EntryPoint="GetSecurityInfo")] static extern uint GetKernelSecurityInfo(IntPtr h,int type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr sd);
 public static bool VerifyKernelQueryDescriptor(string raw,string[] sids,uint required) {
  var sd=new System.Security.AccessControl.RawSecurityDescriptor(raw);if(sd.DiscretionaryAcl==null)return false;
  var grants=new System.Collections.Generic.Dictionary<string,uint>(StringComparer.Ordinal);
  foreach(System.Security.AccessControl.GenericAce item in sd.DiscretionaryAcl){var ace=item as System.Security.AccessControl.CommonAce;
   if(ace==null)return false;if((ace.AceFlags&System.Security.AccessControl.AceFlags.InheritOnly)!=0)continue;
   uint mask=unchecked((uint)ace.AccessMask);
   if(ace.AceQualifier!=System.Security.AccessControl.AceQualifier.AccessAllowed){if((mask&(required|0xf0000000U))!=0)return false;continue;}
   uint previous;grants.TryGetValue(ace.SecurityIdentifier.Value,out previous);grants[ace.SecurityIdentifier.Value]=previous|mask;
  }
  foreach(string sid in sids){uint mask;if(!grants.TryGetValue(sid,out mask)||(mask&required)!=required)return false;}
  return true;
 }
 static string KernelDescriptor(IntPtr h,string path){IntPtr sd;uint status=GetKernelSecurityInfo(h,6,4,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);if(status!=0)throw IoFailure("GetSecurityInfo(Kernel)",path,unchecked((int)status));
  if(sd==IntPtr.Zero)throw IoFailure("Policy(KernelSecurityDescriptor)",path,0);
  // GetSecurityDescriptorLength has no GetLastError contract. Invalid or
  // oversized metadata is a policy refusal, never a fabricated native code.
  try {uint n=GetSecurityDescriptorLength(sd);if(n==0||n>65536)throw IoFailure("Policy(KernelAclBudget)",path,0);byte[] raw=new byte[n];Marshal.Copy(sd,raw,0,(int)n);return new System.Security.AccessControl.RawSecurityDescriptor(raw,0).GetSddlForm(System.Security.AccessControl.AccessControlSections.Access);}finally{LocalFree(sd);}}
 public static bool VerifyRunningAdmission(uint pid,string expectedImage,string[] activeSids){
  if(pid==0)return false;IntPtr p=OpenProcess(0x21000U,false,pid);if(p==IntPtr.Zero){int error=Marshal.GetLastWin32Error();throw IoFailure("OpenProcess(Admission)",expectedImage,error);}IntPtr token=IntPtr.Zero;
  try {uint size=32768;var image=new System.Text.StringBuilder((int)size);
   if(!QueryFullProcessImageNameW(p,0,image,ref size)){int error=Marshal.GetLastWin32Error();throw IoFailure("QueryFullProcessImageName(Admission)",expectedImage,error);}
   if(!String.Equals(image.ToString(),expectedImage,StringComparison.OrdinalIgnoreCase))return false;
   if(!OpenProcessToken(p,0x20008U,out token)){int error=Marshal.GetLastWin32Error();throw IoFailure("OpenProcessToken(Admission)",expectedImage,error);}
   IntPtr user=Marshal.AllocHGlobal(65536);try{uint needed;if(!GetTokenInformation(token,1,user,65536,out needed)){int error=Marshal.GetLastWin32Error();throw IoFailure("GetTokenInformation(Admission)",expectedImage,error);}if(new System.Security.Principal.SecurityIdentifier(Marshal.ReadIntPtr(user)).Value!="S-1-5-18")return false;}finally{Marshal.FreeHGlobal(user);}
   return VerifyKernelQueryDescriptor(KernelDescriptor(p,expectedImage),activeSids,0x1000U)&&VerifyKernelQueryDescriptor(KernelDescriptor(token,expectedImage),activeSids,8U);
  } finally {if(token!=IntPtr.Zero)CloseHandle(token);CloseHandle(p);}
 }
 public static byte[] Security(SafeFileHandle h) {
  return Security(h,DiagnosticPath(h));
 }
 public static byte[] Security(SafeFileHandle h,string path) {
  IntPtr sd;uint status=GetSecurityInfo(h,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);if(status!=0)throw IoFailure("GetSecurityInfo(File)",path,unchecked((int)status));
  if(sd==IntPtr.Zero)throw IoFailure("Policy(FileSecurityDescriptor)",path,0);
  try {uint n=GetSecurityDescriptorLength(sd);if(n==0||n>65536)throw IoFailure("Policy(FileAclBudget)",path,0);byte[] b=new byte[n];Marshal.Copy(sd,b,0,(int)n);return b;}finally{LocalFree(sd);}
 }
}