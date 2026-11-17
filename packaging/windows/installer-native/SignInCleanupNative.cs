using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

// The fixture boundary exercises the actual selection/deletion coordinator
// without enumerating profiles, opening HKU or loading a hive on the test PC.
public sealed class DevourSignInProfile {public string Sid,Directory;}
public interface IDevourSignInHive : IDisposable {
 string ReadRunValue(out uint kind);
 void DeleteRunValue();
}
public interface IDevourSignInCleanupBackend {
 IEnumerable<DevourSignInProfile> Profiles();
 IDevourSignInHive Open(DevourSignInProfile profile);
}
public static class DevourSignInCleanupNative {
 const string ValueName="Devour";
 static readonly Regex UserSid=new Regex(@"^(?:S-1-5-21|S-1-12-1)-[0-9]+-[0-9]+-[0-9]+-[0-9]+$",RegexOptions.CultureInvariant);
 public static string[] CleanupProfiles(IDevourSignInCleanupBackend backend,string expectedCommand) {
  if(backend==null||String.IsNullOrEmpty(expectedCommand)||expectedCommand.Length>32768)throw new ArgumentException("Sign-in cleanup contract refused");
  var failures=new List<string>();var seen=new HashSet<string>(StringComparer.Ordinal);int count=0;
  foreach(var profile in backend.Profiles()){
   if(++count>256)throw new IOException("Windows profile cleanup inventory exceeds 256 profiles");
   if(profile==null||!UserSid.IsMatch(profile.Sid??"")||!seen.Add(profile.Sid)){failures.Add("Sign-in cleanup profile identity refused");continue;}
   try{
    using(var hive=backend.Open(profile)){
     if(hive==null)continue;uint kind;string command=hive.ReadRunValue(out kind);
     // REG_EXPAND_SZ, extra arguments, another executable and similar names
     // are user state. Delete only this exact product-owned REG_SZ command.
     if(kind==1&&String.Equals(command,expectedCommand,StringComparison.OrdinalIgnoreCase))hive.DeleteRunValue();
    }
   }catch(Exception failure){failures.Add("SID="+profile.Sid+"; hive="+Path.Combine(profile.Directory??"","NTUSER.DAT")+"; "+failure.Message);}
  }
  return failures.ToArray();
 }
 public static void CleanupAll() {
  string command="\""+Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Devour\bin\Devour.exe")+"\" --at-sign-in";
  string[] failures=CleanupProfiles(new NativeBackend(),command);
  if(failures.Length!=0)throw new IOException("Devour sign-in cleanup remains pending: "+String.Join(" | ",failures));
 }
 static readonly IntPtr Hku=new IntPtr(unchecked((int)0x80000003));
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegOpenKeyExW(IntPtr parent,string name,uint options,uint access,out IntPtr key);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegQueryValueExW(IntPtr key,string name,IntPtr reserved,out uint kind,byte[] bytes,ref uint length);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegDeleteValueW(IntPtr key,string name);
 [DllImport("advapi32.dll",ExactSpelling=true)] static extern int RegCloseKey(IntPtr key);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegLoadKeyW(IntPtr key,string name,string path);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegUnLoadKeyW(IntPtr key,string name);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int kind,byte[] data,uint size);
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern bool CloseHandle(IntPtr handle);
 [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
 [StructLayout(LayoutKind.Sequential,Pack=1)] struct Privilege {public uint Count;public long Luid;public uint Attributes;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern bool LookupPrivilegeValueW(string system,string name,out long luid);
 [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token,bool disable,ref Privilege state,uint size,out Privilege previous,out uint returned);
 static void Error(int code,string operation){if(code!=0)throw new IOException(operation+"; Win32="+code,new Win32Exception(code));}
 sealed class Privileges : IDisposable {
  IntPtr token;readonly List<Privilege> old=new List<Privilege>();
  internal Privileges(){
   if(!OpenProcessToken(GetCurrentProcess(),0x28,out token))throw new Win32Exception(Marshal.GetLastWin32Error());
   try{foreach(string name in new string[]{"SeBackupPrivilege","SeRestorePrivilege"}){
    long luid;if(!LookupPrivilegeValueW(null,name,out luid))throw new Win32Exception(Marshal.GetLastWin32Error());
    var value=new Privilege{Count=1,Luid=luid,Attributes=2};Privilege previous;uint returned;
    bool adjusted=AdjustTokenPrivileges(token,false,ref value,(uint)Marshal.SizeOf(typeof(Privilege)),out previous,out returned);int code=Marshal.GetLastWin32Error();
    if(!adjusted||code!=0)throw new Win32Exception(code);old.Add(previous);
   }}catch{Dispose();throw;}
  }
  public void Dispose(){if(token==IntPtr.Zero)return;try{for(int i=old.Count-1;i>=0;i--){var previous=old[i];Privilege ignored;uint returned;if(!AdjustTokenPrivileges(token,false,ref previous,(uint)Marshal.SizeOf(typeof(Privilege)),out ignored,out returned))throw new Win32Exception(Marshal.GetLastWin32Error());}}finally{CloseHandle(token);token=IntPtr.Zero;}}
 }
 static IntPtr OpenNoLink(IntPtr parent,string name,uint access){
  IntPtr key;int code=RegOpenKeyExW(parent,name,8,access,out key);if(code==2)return IntPtr.Zero;Error(code,"Open sign-in hive key "+name);
  try{uint kind,length=0;code=RegQueryValueExW(key,"SymbolicLinkValue",IntPtr.Zero,out kind,null,ref length);if(code==0&&kind==6)throw new IOException("Registry symbolic link refused in sign-in cleanup");if(code!=0&&code!=2&&code!=234)Error(code,"Inspect sign-in hive key link");return key;}catch{RegCloseKey(key);throw;}
 }
 sealed class NativeBackend : IDevourSignInCleanupBackend {
  static void AssertInventorySecurity(RegistryKey key){
   var security=key.GetAccessControl();string owner=security.GetOwner(typeof(SecurityIdentifier)).Value;
   if(owner!="S-1-5-18"&&owner!="S-1-5-32-544")throw new IOException("Windows profile inventory owner refused");
   foreach(RegistryAccessRule rule in security.GetAccessRules(true,true,typeof(SecurityIdentifier)))if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&((uint)rule.RegistryRights&0x000d0026U)!=0&&rule.IdentityReference.Value!="S-1-5-18"&&rule.IdentityReference.Value!="S-1-5-32-544")throw new IOException("Windows profile inventory writer refused; SID="+rule.IdentityReference.Value);
  }
  public IEnumerable<DevourSignInProfile> Profiles(){
   using(var machine=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
   using(var list=machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",false)){
    if(list==null)yield break;
    AssertInventorySecurity(list);
    string[] names=list.GetSubKeyNames();if(names.Length>256)throw new IOException("Windows profile inventory exceeds bound");
    foreach(string sid in names){if(!UserSid.IsMatch(sid))continue;using(var item=list.OpenSubKey(sid,false)){
     if(item==null)continue;AssertInventorySecurity(item);object value=item.GetValue("ProfileImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames);
     if(!(value is string)||((string)value).Length>32700)throw new IOException("Windows profile path refused; SID="+sid);
     yield return new DevourSignInProfile{Sid=sid,Directory=Environment.ExpandEnvironmentVariables((string)value)};
    }}
   }
  }
  public IDevourSignInHive Open(DevourSignInProfile profile){return new NativeHive(profile);}
 }
 sealed class NativeHive : IDevourSignInHive {
  IntPtr root;string mount;readonly List<SafeFileHandle> holds=new List<SafeFileHandle>();
  internal NativeHive(DevourSignInProfile profile){
   try{
    root=OpenNoLink(Hku,profile.Sid,0x20019);if(root!=IntPtr.Zero)return;
    string directory=Path.GetFullPath(profile.Directory??"").TrimEnd('\\');
    if(directory.Length<3||directory[1]!=':'||directory[2]!='\\'||directory.StartsWith(@"\\",StringComparison.Ordinal))throw new IOException("Non-local profile directory refused");
    var parents=new List<string>();string part=directory;while(part!=null){parents.Add(part);part=Path.GetDirectoryName(part);}parents.Reverse();
    foreach(string parent in parents)Hold(parent,true,profile.Sid);
    string file=Path.Combine(directory,"NTUSER.DAT");
    // OPEN_EXISTING and non-delete-sharing handles prevent creation or a
    // rename/reparse swap while RegLoadKey opens this exact existing hive.
    Hold(file,false,profile.Sid);
    string candidate="Devour.Uninstall."+Guid.NewGuid().ToString("N");
    using(var privileges=new Privileges()){Error(RegLoadKeyW(Hku,candidate,file),"Load owned sign-in hive");mount=candidate;}
    root=OpenNoLink(Hku,mount,0x20019);if(root==IntPtr.Zero)throw new IOException("Loaded sign-in hive disappeared");
   }catch{Dispose();throw;}
  }
  void Hold(string path,bool directory,string sid){
   SafeFileHandle held=CreateFileW(path,0x20000,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);if(held.IsInvalid){int code=Marshal.GetLastWin32Error();held.Dispose();throw new IOException("Open profile object "+path+"; Win32="+code,new Win32Exception(code));}
   try{
    byte[] tag=new byte[8];if(!GetFileInformationByHandleEx(held,9,tag,8))throw new Win32Exception(Marshal.GetLastWin32Error());uint attributes=BitConverter.ToUInt32(tag,0);
    if((attributes&0x400)!=0||((attributes&16)!=0)!=directory)throw new IOException("Profile reparse/type refused: "+path);
    if(!directory){
     var security=new RawSecurityDescriptor(DevourPrivilegedPathNative.Security(held),0);string owner=security.Owner.Value;
     if(owner!=sid&&owner!="S-1-5-18"&&owner!="S-1-5-32-544")throw new IOException("Profile hive owner refused: "+path);
     byte[] standard=new byte[24];if(!GetFileInformationByHandleEx(held,1,standard,24))throw new Win32Exception(Marshal.GetLastWin32Error());if(BitConverter.ToUInt32(standard,16)!=1)throw new IOException("Profile hive hard-link count refused: "+path);
    }
    holds.Add(held);
   }catch{held.Dispose();throw;}
  }
  IntPtr RunKey(uint access){
   IntPtr current=root;bool owned=false;
   try{foreach(string segment in new string[]{"Software","Microsoft","Windows","CurrentVersion","Run"}){
    IntPtr next=OpenNoLink(current,segment,segment=="Run"?access:0x20019);if(owned)RegCloseKey(current);current=next;owned=current!=IntPtr.Zero;if(!owned)return IntPtr.Zero;
   }owned=false;return current;}finally{if(owned)RegCloseKey(current);}
  }
  public string ReadRunValue(out uint kind){
   kind=0;IntPtr key=RunKey(1);if(key==IntPtr.Zero)return null;
   try{uint size=0;int code=RegQueryValueExW(key,ValueName,IntPtr.Zero,out kind,null,ref size);if(code==2)return null;Error(code,"Read owned sign-in value size");if(kind!=1||size<2||size>65536||size%2!=0)return null;byte[] bytes=new byte[size];Error(RegQueryValueExW(key,ValueName,IntPtr.Zero,out kind,bytes,ref size),"Read owned sign-in value");if(kind!=1||size<2||size>bytes.Length||bytes[size-1]!=0||bytes[size-2]!=0)return null;string value=Encoding.Unicode.GetString(bytes,0,(int)size-2);return value.IndexOf('\0')>=0?null:value;}finally{RegCloseKey(key);}
  }
  public void DeleteRunValue(){
   // Re-read on the same write-capable handle at the final mutation boundary.
   // A concurrent change must never turn an earlier match into broad deletion.
   IntPtr key=RunKey(3);if(key==IntPtr.Zero)return;
   try{uint kind,size=65536;byte[] bytes=new byte[size];int code=RegQueryValueExW(key,ValueName,IntPtr.Zero,out kind,bytes,ref size);if(code==2)return;Error(code,"Recheck owned sign-in value");string expected="\""+Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Devour\bin\Devour.exe")+"\" --at-sign-in";if(kind==1&&size>=2&&size%2==0&&size<=bytes.Length&&bytes[size-1]==0&&bytes[size-2]==0&&String.Equals(Encoding.Unicode.GetString(bytes,0,(int)size-2),expected,StringComparison.OrdinalIgnoreCase))Error(RegDeleteValueW(key,ValueName),"Delete exact owned sign-in value");}finally{RegCloseKey(key);}
  }
  public void Dispose(){
   Exception failure=null;try{if(root!=IntPtr.Zero){Error(RegCloseKey(root),"Close sign-in hive");root=IntPtr.Zero;}if(mount!=null){using(var privileges=new Privileges()){int code=RegUnLoadKeyW(Hku,mount);if(code!=2)Error(code,"Unload owned sign-in hive "+mount);}mount=null;}}catch(Exception error){failure=error;}
   finally{foreach(var hold in holds)hold.Dispose();holds.Clear();}if(failure!=null)throw failure;
  }
 }
}
