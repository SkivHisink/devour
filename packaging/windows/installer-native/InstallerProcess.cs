using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class DevourInstallerProcessResult {
 public int ExitCode;
 public string Output;
 public bool TimedOut, Truncated;
 public string NativeBoot,NativeLease;
 public int NativeOwner;
 public long NativeBirth;
}
public static class DevourInstallerProcess {
 [DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);
 // Inert process fixtures opt in before launching valid native children. The
 // mode is inherited at CreateProcess, including failures before managed code
 // can run; it suppresses critical-error, crash and missing-file UI dialogs.
 public static void SuppressNativeErrorDialogs(){SetErrorMode(0x8003);}
 [StructLayout(LayoutKind.Sequential)] struct JobSecurity {public int Length;public IntPtr Descriptor;public int Inherit;}
 [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int kind,byte[] data,int length,out int returned);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out long creation,out long exit,out long kernel,out long user);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint timeout);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateJobObjectW(ref JobSecurity attributes,string name);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle OpenJobObjectW(uint access,bool inherit,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(SafeFileHandle job,IntPtr process);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,SafeFileHandle job,out bool result);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(SafeFileHandle job,int kind,byte[] data,int length,IntPtr returned);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint revision,out IntPtr descriptor,out uint size);
 [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr data);
 // CM_ is an SDK header macro, not a DLL export. Keep the managed name but
 // bind explicitly to the real export (and never apply A/W name mangling).
 [DllImport("cfgmgr32.dll",EntryPoint="CMP_WaitNoPendingInstallEvents",ExactSpelling=true)] static extern uint CM_WaitNoPendingInstallEvents(uint timeout);
 sealed class LegacyReconciliationLease : IDisposable {
  Mutex value;internal LegacyReconciliationLease(Mutex mutex){value=mutex;}
  public void Dispose(){if(value!=null){value.ReleaseMutex();value.Dispose();value=null;}}
 }
 public static IDisposable AcquireLegacyReconciliationLease() {
  var security=new System.Security.AccessControl.MutexSecurity();security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)");
  bool created;var mutex=new Mutex(false,@"Global\DevourNetworkAdapterMutation-v1",out created,security);bool held=false;
  try{
   var acl=mutex.GetAccessControl();string owner=acl.GetOwner(typeof(System.Security.Principal.SecurityIdentifier)).Value;
   if(owner!="S-1-5-18"&&owner!="S-1-5-32-544")throw new IOException("Native recovery mutation lease owner refused");
   var raw=new System.Security.AccessControl.RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0);
   if(!acl.AreAccessRulesProtected||raw.DiscretionaryAcl==null)throw new IOException("Native recovery mutation lease DACL refused");
   foreach(System.Security.AccessControl.MutexAccessRule rule in acl.GetAccessRules(true,true,typeof(System.Security.Principal.SecurityIdentifier)))if(rule.AccessControlType==System.Security.AccessControl.AccessControlType.Allow&&rule.IdentityReference.Value!="S-1-5-18"&&rule.IdentityReference.Value!="S-1-5-32-544")throw new IOException("Native recovery mutation lease writer refused");
   try{held=mutex.WaitOne(2000);}catch(AbandonedMutexException){held=true;}
   if(!held)throw new IOException("Native recovery mutation lease is busy");
   if(CM_WaitNoPendingInstallEvents(30000)!=0)throw new IOException("Windows PnP is still completing native work; retry after the current operation finishes");
   return new LegacyReconciliationLease(mutex);
  }catch{if(held)mutex.ReleaseMutex();mutex.Dispose();throw;}
 }
 public static IDisposable AcquireLegacyMsiExecutionLease() {
  // Direct PowerShell has no admitted MSI server ancestor. Own the execute
  // mutex throughout reconciliation, including the case where an orphaned
  // native MSI client died while its RPC server still executes the package.
  Mutex mutex=null;bool held=false;
  try{
   try{mutex=Mutex.OpenExisting(@"Global\_MSIExecute",System.Security.AccessControl.MutexRights.Synchronize|System.Security.AccessControl.MutexRights.Modify|System.Security.AccessControl.MutexRights.ReadPermissions);}
   catch(WaitHandleCannotBeOpenedException){var security=new System.Security.AccessControl.MutexSecurity();security.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)");bool created;mutex=new Mutex(false,@"Global\_MSIExecute",out created,security);}
   var acl=mutex.GetAccessControl();string owner=acl.GetOwner(typeof(System.Security.Principal.SecurityIdentifier)).Value;
   if(owner!="S-1-5-18"&&owner!="S-1-5-32-544")throw new IOException("Legacy MSI execute lease owner is unknown");
   if(new System.Security.AccessControl.RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0).DiscretionaryAcl==null)throw new IOException("Legacy MSI execute lease DACL is unknown");
   try{held=mutex.WaitOne(2000);}catch(AbandonedMutexException){held=true;}
   if(!held)throw new IOException("Windows Installer is still executing native work");
   return new LegacyReconciliationLease(mutex);
  }catch{if(mutex!=null){if(held)mutex.ReleaseMutex();mutex.Dispose();}throw;}
 }
 static string JobName(string lease){Guid id;if(!Guid.TryParseExact(lease,"D",out id)||id==Guid.Empty||lease!=id.ToString("D"))throw new IOException("Native operation lease identity refused");return @"Global\Devour.NativeOperation."+lease;}
 public static string CurrentBootIdentity() {
  // SYSTEM_BOOT_ENVIRONMENT_INFORMATION starts with the kernel boot GUID.
  // Fail closed if the OS cannot supply it; wall time/uptime is not identity.
  byte[] data=new byte[32];int returned;int status=NtQuerySystemInformation(90,data,data.Length,out returned);
  if(status<0||returned<16)throw new IOException("Native operation boot identity unavailable");
  byte[] value=new byte[16];Array.Copy(data,value,16);var boot=new Guid(value);if(boot==Guid.Empty)throw new IOException("Native operation boot identity is empty");return boot.ToString("D");
 }
 static long Birth(IntPtr process){long creation,exit,kernel,user;if(!GetProcessTimes(process,out creation,out exit,out kernel,out user)||creation<=0)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());return creation;}
 public static long CurrentProcessBirthIdentity(){return Birth(GetCurrentProcess());}
 static SafeFileHandle CreateOwnershipJob(string lease) {
  IntPtr descriptor;uint size;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)",1,out descriptor,out size))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  try{var attributes=new JobSecurity{Length=Marshal.SizeOf(typeof(JobSecurity)),Descriptor=descriptor};var job=CreateJobObjectW(ref attributes,JobName(lease));int error=Marshal.GetLastWin32Error();if(job.IsInvalid||error==183){job.Dispose();throw new IOException("Native operation job creation refused",new System.ComponentModel.Win32Exception(error));}return job;}
  finally{LocalFree(descriptor);}
 }
 static long RetainOwnershipJobForChild(SafeFileHandle job,IntPtr child) {
  // Membership retains the job's accounting object, but keep an actual named
  // object handle alive in every native descendant so a later coordinator can
  // still reopen and query that job after installer/helper handles are gone.
  IntPtr retained;if(!DuplicateHandle(GetCurrentProcess(),job,child,out retained,4,true,0))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());return retained.ToInt64();
 }
 static bool CurrentProcessIsInOwnershipJob(SafeFileHandle job){bool result;if(!IsProcessInJob(GetCurrentProcess(),job,out result))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());return result;}
 static uint OwnershipJobActiveProcessCount(SafeFileHandle job){byte[] accounting=new byte[48];if(!QueryInformationJobObject(job,1,accounting,accounting.Length,IntPtr.Zero))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());return BitConverter.ToUInt32(accounting,40);}
 // The job has no kill-on-close or breakaway limits. Windows keeps it until
 // every member exits, even when both installer and retention helper die.
 // The helper joins before stdin handoff, so no native instruction can escape.
 public static string ObserveNativeOperationOwner(string boot,int owner,long birth,string lease) {
  return ObserveNativeOperationOwner(boot,owner,birth,lease,false);
 }
 public static string ObserveNativeOperationOwner(string boot,int owner,long birth,string lease,bool terminal) {
  Guid parsed;if(!Guid.TryParseExact(boot,"D",out parsed)||parsed==Guid.Empty||boot!=parsed.ToString("D")||owner<=0||birth<=0)throw new IOException("Native operation owner identity refused");
  string jobName=JobName(lease);if(boot!=CurrentBootIdentity())return "Orphaned";
  IntPtr process=terminal?IntPtr.Zero:OpenProcess(0x00101000,false,owner);
  if(process==IntPtr.Zero){if(!terminal){int error=Marshal.GetLastWin32Error();if(error!=87)throw new System.ComponentModel.Win32Exception(error);}}
  else try{uint wait=WaitForSingleObject(process,0);if(wait==0xFFFFFFFF)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());if(wait==258&&Birth(process)==birth)return "Active";}finally{CloseHandle(process);}
  using(var job=OpenJobObjectW(4,false,jobName)){
   if(job.IsInvalid){int error=Marshal.GetLastWin32Error();if(error==2)return "Orphaned";throw new System.ComponentModel.Win32Exception(error);}
   return OwnershipJobActiveProcessCount(job)==0?"Orphaned":"Active";
  }
 }
 static readonly object PendingGate=new object();static int ActiveCommands;
 // Product PowerShell drains this before compensation and host exit. A
 // bounded caller refusal is not permission to abandon resumed native work.
 public static bool WaitForPending(int timeoutMs){
  if(timeoutMs<1||timeoutMs>120000)throw new ArgumentOutOfRangeException("timeoutMs");
  var clock=Stopwatch.StartNew();lock(PendingGate){while(ActiveCommands!=0){int remaining=timeoutMs-(int)Math.Min(timeoutMs,clock.ElapsedMilliseconds);if(remaining<=0)return false;Monitor.Wait(PendingGate,remaining);}return true;}
 }
 // Only the detached retention host may outlive the foreground deadline.
 // Duplicate admitted handles before dispatch; timeout never kills native PnP.
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool DuplicateHandle(IntPtr sourceProcess,SafeFileHandle source,IntPtr targetProcess,out IntPtr target,uint access,bool inherit,uint options);
 [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int kind);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetHandleInformation(IntPtr handle,out uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int kind,byte[] bytes,uint count);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder name,uint count,uint flags);
 static string PsLiteral(string text){return "'"+text.Replace("'","''")+"'";}
 static readonly object StartGate=new object();
 static bool StartRetentionHost(Process process) {
  // .NET Framework Process.Start inherits handles. Exclude the installer's
  // original QuietExec pipes so EOF is not kept open by a detached helper.
  lock(StartGate){var restore=new List<IntPtr>();try{
   foreach(int kind in new int[]{-10,-11,-12}){IntPtr handle=GetStdHandle(kind);uint flags;if(handle==IntPtr.Zero||handle==new IntPtr(-1)||!GetHandleInformation(handle,out flags)||(flags&1)==0)continue;
    if(!SetHandleInformation(handle,1,0))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());restore.Add(handle);}
   return process.Start();
  }finally{foreach(IntPtr handle in restore)if(!SetHandleInformation(handle,1,1))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}}
 }
 static void Debt(string path,string attempt,bool mutated,string state,int exit,string boot,int owner,long birth,string lease,bool replace) {
  string text="{\"magic\":\"RBNATIVE1\",\"state\":\""+state+"\",\"attempt\":\""+attempt+"\",\"mutated\":"+(mutated?"true":"false")+",\"boot\":\""+boot+"\",\"owner\":"+owner.ToString(System.Globalization.CultureInfo.InvariantCulture)+",\"birth\":"+birth.ToString(System.Globalization.CultureInfo.InvariantCulture)+",\"lease\":\""+lease+"\""+(state=="TERMINAL"?",\"exit\":"+exit.ToString(System.Globalization.CultureInfo.InvariantCulture):"")+"}";
  DevourPrivilegedPathNative.WritePrivateAtomic(path,Encoding.ASCII.GetBytes(text),replace);
 }
 public static string FileArgumentPath(string argument) {
  if(String.IsNullOrEmpty(argument))return null;
  string candidate=argument;
  if(candidate.Length>=2&&candidate[0]=='"'&&candidate[candidate.Length-1]=='"')candidate=candidate.Substring(1,candidate.Length-2);
  // Drive-absolute file arguments only. Command tokens, UNC/drive-relative
  // values and composed command lines are not filesystem input authority.
  if(candidate.Length<3||!((candidate[0]>='A'&&candidate[0]<='Z')||(candidate[0]>='a'&&candidate[0]<='z'))||candidate[1]!=':'||(candidate[2]!='\\'&&candidate[2]!='/'))return null;
  if(candidate.IndexOfAny(Path.GetInvalidPathChars())>=0)return null;
  try{return Path.GetFullPath(candidate);}
  catch(ArgumentException){return null;}
  catch(NotSupportedException){return null;}
  catch(PathTooLongException){return null;}
 }
 static bool RetainForChild(SafeFileHandle handle,string executable,string[] arguments,string loader) {
  if(handle==null||handle.IsClosed||handle.IsInvalid)return false;
  byte[] attributes=new byte[8];if(!GetFileInformationByHandleEx(handle,9,attributes,8))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  if((BitConverter.ToUInt32(attributes,0)&16)!=0)return true;
  var name=new StringBuilder(32768);uint count=GetFinalPathNameByHandleW(handle,name,32768,0);if(count==0||count>=32768)throw new IOException("Retained input identity is unavailable");
  string path=name.ToString();if(path.StartsWith("\\\\?\\",StringComparison.Ordinal))path=path.Substring(4);
  // Keep command inputs, helper leaves and image-side DLLs. The GUI leaf is
  // independent: MSI must remain able to restore its original working bytes.
  if(String.Equals(path,executable,StringComparison.OrdinalIgnoreCase)||String.Equals(path,loader,StringComparison.OrdinalIgnoreCase)||String.Equals(path,Path.Combine(Path.GetDirectoryName(loader),"DevourInstallerNative.dll"),StringComparison.OrdinalIgnoreCase))return true;
  if(String.Equals(Path.GetDirectoryName(path),Path.GetDirectoryName(executable),StringComparison.OrdinalIgnoreCase)&&String.Equals(Path.GetExtension(path),".dll",StringComparison.OrdinalIgnoreCase))return true;
  foreach(string argument in arguments){string input=FileArgumentPath(argument);if(input!=null&&String.Equals(path,input,StringComparison.OrdinalIgnoreCase))return true;}
  return false;
 }
 public static DevourInstallerProcessResult RunRetained(string executable,string[] arguments,int timeoutMs,int maxOutputChars,string loader,string loaderSha256,string assemblySha256,string debtPath,string attempt,bool mutated,SafeFileHandle[] retained) {
  Guid parsed;if(!Guid.TryParseExact(attempt,"D",out parsed)||parsed==Guid.Empty||attempt!=parsed.ToString("D")||!Path.IsPathRooted(loader)||loaderSha256==null||loaderSha256.Length!=64||assemblySha256==null||assemblySha256.Length!=64||retained==null||retained.Length>16384)throw new ArgumentException("Installer retention contract refused");
  if(String.IsNullOrEmpty(executable)||!Path.IsPathRooted(executable)||arguments==null||arguments.Length>256||timeoutMs<1||timeoutMs>120000||maxOutputChars<1||maxOutputChars>65536)throw new ArgumentException("Bounded installer process contract refused");
  // Flush before any native instruction. Failed handoff is conservative debt.
  string boot=CurrentBootIdentity(),lease=Guid.NewGuid().ToString("D");int owner=Process.GetCurrentProcess().Id;long birth=CurrentProcessBirthIdentity();
  var ownership=CreateOwnershipJob(lease);
  try{Debt(debtPath,attempt,mutated,"PENDING",-1,boot,owner,birth,lease,false);}catch{ownership.Dispose();throw;}
   var operationClock=Stopwatch.StartNew();var state=new Pending(maxOutputChars);var hostErrors=new Capture(8192,true);Process helper=null;Thread hostErrorReader=null;bool dispatched=false;
  var worker=new Thread(delegate(){
   try{
    string bootstrap="$ErrorActionPreference='Stop';$mode=[string]$ExecutionContext.SessionState.LanguageMode;if($mode -cne 'FullLanguage'){throw ('Devour native retention requires FullLanguage; actual LanguageMode='+$mode)};[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::Error.WriteLine('RB_RETENTION_HOST1 LanguageMode='+$mode);$f=[IO.FileStream]::new("+PsLiteral(loader)+",[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);try{$h=[Security.Cryptography.SHA256]::Create();try{$v=[BitConverter]::ToString($h.ComputeHash($f)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()};if($v -cne "+PsLiteral(loaderSha256)+"){throw 'Installer retention loader pin refused'};. "+PsLiteral(loader)+";if($Script:DevourInstallerNativeExpectedSha256 -cne "+PsLiteral(assemblySha256)+"){throw 'Installer retention assembly pin refused'};Initialize-DevourInstallerNative;[DevourInstallerProcess]::RunRetainedChild()}finally{$f.Dispose()}";
    var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(bootstrap)));
    start.UseShellExecute=false;start.CreateNoWindow=true;start.WindowStyle=ProcessWindowStyle.Hidden;start.RedirectStandardInput=true;start.RedirectStandardOutput=true;start.RedirectStandardError=true;
    start.StandardErrorEncoding=new UTF8Encoding(false);helper=new Process();helper.StartInfo=start;if(!StartRetentionHost(helper))throw new IOException("Installer retention host did not start");hostErrorReader=new Thread(delegate(){hostErrors.Read(helper.StandardError);});hostErrorReader.IsBackground=true;hostErrorReader.Start();
    if(!AssignProcessToJobObject(ownership,helper.Handle))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    owner=helper.Id;birth=Birth(helper.Handle);
    Debt(debtPath,attempt,mutated,"PENDING",-1,boot,owner,birth,lease,true);
    // The native child also inherits admitted read leases: antivirus killing
    // the helper cannot drop the live command's file/directory authority.
    var inherited=new List<long>();inherited.Add(RetainOwnershipJobForChild(ownership,helper.Handle));foreach(var hold in retained){if(!RetainForChild(hold,executable,arguments,loader))continue;IntPtr duplicate;if(!DuplicateHandle(GetCurrentProcess(),hold,helper.Handle,out duplicate,0,true,2))throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());inherited.Add(duplicate.ToInt64());}
    using(var bytes=new MemoryStream()){using(var writer=new BinaryWriter(bytes,Encoding.UTF8,true)){
     writer.Write("RBNATIVE1");writer.Write(executable);writer.Write(arguments.Length);foreach(string argument in arguments)writer.Write(argument);writer.Write(timeoutMs);writer.Write(maxOutputChars);writer.Write(debtPath);writer.Write(attempt);writer.Write(mutated);writer.Write(boot);writer.Write(lease);writer.Write(inherited.Count);foreach(long hold in inherited)writer.Write(hold);
    }if(bytes.Length>1048576)throw new IOException("Installer retention handoff exceeds bound");
     lock(state.Gate){if(state.Abandoned){helper.StandardInput.Close();throw new TimeoutException("Installer retention handoff deadline");}}
     dispatched=true;helper.StandardInput.WriteLine(Convert.ToBase64String(bytes.ToArray()));helper.StandardInput.Close();
    }
    string line=helper.StandardOutput.ReadLine();helper.WaitForExit();hostErrorReader.Join(1000);if(line==null||line.Length>360000)throw new IOException("Installer retention result is unavailable; host exit="+helper.ExitCode.ToString(System.Globalization.CultureInfo.InvariantCulture));
    while(OwnershipJobActiveProcessCount(ownership)!=0){if(operationClock.ElapsedMilliseconds>=timeoutMs)throw new TimeoutException("Installer retention descendants are still finishing within the owned job");Thread.Sleep(10);}
    using(var bytes=new MemoryStream(Convert.FromBase64String(line)))using(var reader=new BinaryReader(bytes,Encoding.UTF8)){
     if(reader.ReadString()!="RBNATIVE1")throw new IOException("Installer retention result refused");state.Exit=reader.ReadInt32();bool truncated=reader.ReadBoolean();string output=reader.ReadString();if(output.Length>maxOutputChars||bytes.Position!=bytes.Length)throw new IOException("Installer retention result bound");lock(state.Capture.Gate){state.Capture.Truncated=truncated;state.Capture.Text.Append(output);}
    }
   }catch(Exception failure){
    failure.Data["DevourPowerShellHost"]=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
    lock(hostErrors.Gate){string tail=hostErrors.Text.ToString();failure.Data["DevourRetentionStderr"]=tail;failure.Data["DevourRetentionStderrTruncated"]=hostErrors.Truncated;failure.Data["DevourPowerShellLanguageMode"]=hostErrors.HostLanguageMode??"Unknown (host did not report)";}
    try{if(helper!=null&&helper.HasExited)failure.Data["DevourRetentionHostExit"]=helper.ExitCode;}catch{}
    state.Error=failure;if(!dispatched){try{if(helper!=null)helper.StandardInput.Close();}catch{}try{Debt(debtPath,attempt,mutated,"TERMINAL",-1,boot,owner,birth,lease,true);}catch{}}}
   finally{ownership.Dispose();if(helper!=null){try{helper.Dispose();}catch(Exception failure){if(state.Error==null)state.Error=failure;}}lock(state.Gate){state.Completed=true;Monitor.PulseAll(state.Gate);}}
  });worker.IsBackground=true;try{worker.Start();}catch{ownership.Dispose();try{Debt(debtPath,attempt,mutated,"TERMINAL",-1,boot,owner,birth,lease,true);}catch{}throw;}
  var clock=Stopwatch.StartNew();lock(state.Gate){while(!state.Completed){int remaining=timeoutMs-(int)Math.Min(timeoutMs,clock.ElapsedMilliseconds);if(remaining<=0)break;Monitor.Wait(state.Gate,remaining);}if(!state.Completed)state.Abandoned=true;
   if(state.Completed&&state.Error!=null)throw new IOException("Installer retained command failed (Win32="+NativeError(state.Error).ToString(System.Globalization.CultureInfo.InvariantCulture)+"; path="+executable+")",state.Error);
    lock(state.Capture.Gate){return new DevourInstallerProcessResult{ExitCode=state.Completed?state.Exit:-1,Output=state.Capture.Text.ToString(),TimedOut=!state.Completed,Truncated=state.Capture.Truncated,NativeBoot=boot,NativeOwner=owner,NativeBirth=birth,NativeLease=lease};}}
 }
 public static void RunRetainedChild() {
  var holds=new List<SafeFileHandle>();string debtPath=null,attempt=null,boot=null,lease=null;bool mutated=false,started=false;int exit=-1;int owner=Process.GetCurrentProcess().Id;long birth=CurrentProcessBirthIdentity();
  try{
   string line=Console.ReadLine();if(line==null||line.Length>1400000)throw new IOException("Installer retention handoff is unavailable");
   string executable;string[] arguments;int timeout,limit;
   using(var bytes=new MemoryStream(Convert.FromBase64String(line)))using(var reader=new BinaryReader(bytes,Encoding.UTF8)){
    if(reader.ReadString()!="RBNATIVE1")throw new IOException("Installer retention handoff refused");executable=reader.ReadString();int count=reader.ReadInt32();if(count<0||count>256)throw new IOException("Installer retention argument bound");arguments=new string[count];for(int i=0;i<count;i++)arguments[i]=reader.ReadString();timeout=reader.ReadInt32();limit=reader.ReadInt32();debtPath=reader.ReadString();attempt=reader.ReadString();mutated=reader.ReadBoolean();boot=reader.ReadString();lease=reader.ReadString();count=reader.ReadInt32();if(count<1||count>16385)throw new IOException("Installer retention handle bound");for(int i=0;i<count;i++)holds.Add(new SafeFileHandle(new IntPtr(reader.ReadInt64()),true));if(bytes.Position!=bytes.Length)throw new IOException("Installer retention trailing data");
   }
   if(holds.Count==0||!CurrentProcessIsInOwnershipJob(holds[0]))throw new IOException("Installer retention host lost its owned job");
   started=true;var result=RunBounded(executable,arguments,timeout,limit);while(!WaitForPending(1000)){} // detached host only
   exit=result.TimedOut?-1:result.ExitCode;Debt(debtPath,attempt,mutated,"TERMINAL",exit,boot,owner,birth,lease,true);
   using(var bytes=new MemoryStream()){using(var writer=new BinaryWriter(bytes,Encoding.UTF8,true)){writer.Write("RBNATIVE1");writer.Write(exit);writer.Write(result.Truncated);writer.Write(result.Output??"");}try{Console.WriteLine(Convert.ToBase64String(bytes.ToArray()));}catch(IOException){}}
  }catch{if(started){while(!WaitForPending(1000)){}try{Debt(debtPath,attempt,mutated,"TERMINAL",-1,boot,owner,birth,lease,true);}catch{}}throw;}
  finally{foreach(var hold in holds)hold.Dispose();if(!started&&debtPath!=null&&boot!=null&&lease!=null){try{Debt(debtPath,attempt,mutated,"TERMINAL",-1,boot,owner,birth,lease,true);}catch{}}}
 }
 public static string Quote(string value) {
  if(value==null)throw new ArgumentNullException("value");
  // Preserve ordinary switches verbatim. Some native tools (notably cmd.exe)
  // parse switches before their quoted argument grammar; quoted "/d" is not
  // interchangeable with /d. Whitespace/quote/empty values still use the full
  // Windows backslash-before-quote algorithm below.
  bool plain=value.Length>0;foreach(char c in value){if(Char.IsWhiteSpace(c)||c=='"'){plain=false;break;}}
  if(plain)return value;
  var text=new StringBuilder("\"");int slashes=0;
  foreach(char c in value){if(c=='\\'){slashes++;continue;}if(c=='\"'){text.Append('\\',slashes*2+1);text.Append(c);}else{text.Append('\\',slashes);text.Append(c);}slashes=0;}
  text.Append('\\',slashes*2);text.Append('"');return text.ToString();
 }
 sealed class Capture {
  internal readonly object Gate=new object();internal readonly StringBuilder Text=new StringBuilder();
   internal readonly int Limit;internal readonly bool Tail;internal bool Truncated;internal string HostLanguageMode;
   internal Capture(int limit):this(limit,false){}
   internal Capture(int limit,bool tail){Limit=limit;Tail=tail;}
   internal void Read(StreamReader stream){try{char[] block=new char[2048];int count;while((count=stream.Read(block,0,block.Length))>0){lock(Gate){if(Tail){Text.Append(block,0,count);if(HostLanguageMode==null){var mode=System.Text.RegularExpressions.Regex.Match(Text.ToString(),@"(?:RB_RETENTION_HOST1 LanguageMode=|actual LanguageMode=)(FullLanguage|ConstrainedLanguage|RestrictedLanguage|NoLanguage)");if(mode.Success)HostLanguageMode=mode.Groups[1].Value;}if(Text.Length>Limit){Text.Remove(0,Text.Length-Limit);Truncated=true;}}else{int take=Math.Min(count,Limit-Text.Length);if(take>0)Text.Append(block,0,take);if(take<count)Truncated=true;}}}}catch(IOException){}catch(ObjectDisposedException){}}
 }
 sealed class Pending {
  internal readonly object Gate=new object();internal readonly Capture Capture;
  internal bool Completed, Abandoned;internal Exception Error;internal int Exit=-1;
  internal Pending(int limit){Capture=new Capture(limit);}
 }
 static Mutex TapMutationLease(string executable) {
  if(!String.Equals(Path.GetFileName(executable),"tapctl.exe",StringComparison.OrdinalIgnoreCase))return null;
  var security=new System.Security.AccessControl.MutexSecurity();
  security.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)");
  bool created;var lease=new Mutex(false,"Global\\DevourNetworkAdapterMutation-v1",out created,security);
  bool held=false;try{held=lease.WaitOne(2000);}catch(AbandonedMutexException){lease.ReleaseMutex();lease.Dispose();throw new IOException("A previous VPN adapter operation did not finish; retry after Windows finishes recovery (Win32=735).");}
   if(!held){lease.Dispose();throw new IOException("VPN adapter maintenance is still running; retry after the current operation finishes (Win32=258).");}
  return lease;
 }
 static int NativeError(Exception failure){for(Exception current=failure;current!=null;current=current.InnerException){var native=current as System.ComponentModel.Win32Exception;if(native!=null)return native.NativeErrorCode;if((unchecked((uint)current.HResult)&0xFFFF0000U)==0x80070000U)return current.HResult&0xFFFF;}return 0;}
 public static DevourInstallerProcessResult RunBounded(string executable,string[] arguments,int timeoutMs,int maxOutputChars) {
  if(String.IsNullOrEmpty(executable)||!Path.IsPathRooted(executable)||arguments==null||timeoutMs<1||timeoutMs>120000||maxOutputChars<1||maxOutputChars>65536)throw new ArgumentException("Bounded installer process contract refused");
  var joined=new StringBuilder();foreach(string argument in arguments){if(joined.Length>0)joined.Append(' ');joined.Append(Quote(argument));}if(joined.Length>30000)throw new ArgumentException("Installer argument bound");
  var state=new Pending(maxOutputChars);var command=joined.ToString();
  var worker=new Thread(delegate(){
   Process process=null;Mutex mutation=null;Thread first=null,second=null;StreamReader output=null,error=null;bool started=false;
   Action<Action> safe=delegate(Action action){try{action();}catch(Exception failure){if(state.Error==null)state.Error=failure;}};
   try {
    // Only tapctl needs the parent-side PnP lease. Agent maintenance takes its
    // own exact native leases; holding those in its parent would deadlock it.
    mutation=TapMutationLease(executable);
    lock(state.Gate){if(state.Abandoned)return;}
    var start=new ProcessStartInfo(executable,command);start.UseShellExecute=false;start.CreateNoWindow=true;start.WindowStyle=ProcessWindowStyle.Hidden;start.RedirectStandardOutput=true;start.RedirectStandardError=true;
    process=new Process();process.StartInfo=start;if(!process.Start())throw new IOException("Installer process did not start");started=true;
    output=process.StandardOutput;error=process.StandardError;
    first=new Thread(delegate(){state.Capture.Read(output);});second=new Thread(delegate(){state.Capture.Read(error);});first.IsBackground=true;second.IsBackground=true;first.Start();second.Start();
    // The synchronous caller has a deadline. This worker keeps the process,
    // pipes and (tapctl-only) lease until the resumed native child finishes.
    // It is never terminated inside PnP. MSI Guard also retains its job tree.
   } catch(Exception failure){state.Error=failure;}
   finally {
    if(started){
     bool exited=false;
     while(!exited){try{exited=process.WaitForExit(1000);}catch(Exception failure){if(state.Error==null)state.Error=failure;Thread.Sleep(250);}}
     safe(delegate(){state.Exit=process.ExitCode;});
    }
    if(first!=null&&(first.ThreadState&System.Threading.ThreadState.Unstarted)==0)safe(delegate(){first.Join(500);});
    if(second!=null&&(second.ThreadState&System.Threading.ThreadState.Unstarted)==0)safe(delegate(){second.Join(500);});
    if(output!=null)safe(delegate(){output.Dispose();});if(error!=null)safe(delegate(){error.Dispose();});
    if(first!=null&&(first.ThreadState&System.Threading.ThreadState.Unstarted)==0)safe(delegate(){first.Join(1000);});
    if(second!=null&&(second.ThreadState&System.Threading.ThreadState.Unstarted)==0)safe(delegate(){second.Join(1000);});
    if(process!=null)safe(delegate(){process.Dispose();});
    // A named mutex is released on the same worker which acquired it.
    if(mutation!=null){safe(delegate(){mutation.ReleaseMutex();});safe(delegate(){mutation.Dispose();});}
    lock(state.Gate){state.Completed=true;Monitor.PulseAll(state.Gate);}
    lock(PendingGate){ActiveCommands--;Monitor.PulseAll(PendingGate);}
   }
  });worker.IsBackground=false;
  lock(PendingGate){ActiveCommands++;}
  try{worker.Start();}catch{lock(PendingGate){ActiveCommands--;Monitor.PulseAll(PendingGate);}throw;}
  var clock=Stopwatch.StartNew();
  lock(state.Gate){
   while(!state.Completed){int remaining=timeoutMs-(int)Math.Min(timeoutMs,clock.ElapsedMilliseconds);if(remaining<=0)break;Monitor.Wait(state.Gate,remaining);}
   if(!state.Completed)state.Abandoned=true;
   if(state.Completed&&state.Error!=null)throw new IOException("Installer native command failed (Win32="+NativeError(state.Error).ToString(System.Globalization.CultureInfo.InvariantCulture)+"; path="+executable+")",state.Error);
   lock(state.Capture.Gate){return new DevourInstallerProcessResult{ExitCode=state.Completed?state.Exit:-1,Output=state.Capture.Text.ToString(),TimedOut=!state.Completed,Truncated=state.Capture.Truncated};}
  }
 }
}
