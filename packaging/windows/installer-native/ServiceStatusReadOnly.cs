using System;using System.Runtime.InteropServices;
public static class DevourServiceStatusReadOnly {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManagerW(string m,string d,uint a);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenServiceW(IntPtr m,string n,uint a);
 [DllImport("advapi32.dll")] static extern bool QueryServiceStatusEx(IntPtr h,int c,byte[] b,uint n,out uint needed);
 [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
 public static int Read(){IntPtr m=OpenSCManagerW(null,null,1);if(m==IntPtr.Zero)return 11;IntPtr h=IntPtr.Zero;try{h=OpenServiceW(m,"DevourVpnAgent",4);uint n;byte[] b=new byte[36];if(h==IntPtr.Zero||!QueryServiceStatusEx(h,0,b,36,out n))return 11;uint win=BitConverter.ToUInt32(b,12),code=BitConverter.ToUInt32(b,16);return win==1066&&(code&0xFFFFFF00U)==0x52420000U&&(code&255)>0&&(code&255)<=15?(int)(code&255):11;}finally{if(h!=IntPtr.Zero)CloseServiceHandle(h);CloseServiceHandle(m);}}
 public static uint ReadPid(){return ReadPid("DevourVpnAgent");}
 public static uint ReadPid(string name){if(name!="DevourVpnAgent"&&name!="DevourAmneziaWireGuardTunnel"&&name!="DevourAmneziaWireGuardReserveTunnel")throw new ArgumentException("Service name is not owned");IntPtr m=OpenSCManagerW(null,null,1);if(m==IntPtr.Zero)return 0;IntPtr h=IntPtr.Zero;try{h=OpenServiceW(m,name,4);uint n;byte[] b=new byte[36];return h!=IntPtr.Zero&&QueryServiceStatusEx(h,0,b,36,out n)?BitConverter.ToUInt32(b,28):0;}finally{if(h!=IntPtr.Zero)CloseServiceHandle(h);CloseServiceHandle(m);}}
 public static int ReadRegistration(string name) {
  if(name!="DevourVpnAgent"&&name!="DevourAmneziaWireGuardTunnel"&&name!="DevourAmneziaWireGuardReserveTunnel")
   throw new ArgumentException("Service name is not owned");
  IntPtr manager=OpenSCManagerW(null,null,1);
  // An SCM failure cannot prove anything about an individual service.
  if(manager==IntPtr.Zero)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
  try {
   IntPtr service=OpenServiceW(manager,name,4);
   if(service==IntPtr.Zero)return Marshal.GetLastWin32Error();
   CloseServiceHandle(service);
   return 0;
  } finally {CloseServiceHandle(manager);}
 }
}

// Fixed-service configuration capture/restore for installer compensation.
// No localized sc.exe text is parsed and no caller-selected service is opened.
public sealed class DevourOwnedServiceSnapshot {
 public string[] Dependencies;
 public uint ResetPeriod;
 public string RebootMessage;
 public string Command;
 public uint[] ActionTypes;
 public uint[] ActionDelays;
 public bool FailureOnNonCrash;
}
public static class DevourOwnedServiceConfiguration {
 [StructLayout(LayoutKind.Sequential)] struct Configuration {public uint Type,Start,Error;public IntPtr Image,Group;public uint Tag;public IntPtr Dependencies,Account,Display;}
 [StructLayout(LayoutKind.Sequential)] struct Failures {public uint Reset;public IntPtr Reboot,Command;public uint Count;public IntPtr Actions;}
 [StructLayout(LayoutKind.Sequential)] struct Action {public uint Type,Delay;}
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenServiceW(IntPtr manager,string name,uint access);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceConfigW(IntPtr service,IntPtr buffer,uint size,out uint needed);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceConfig2W(IntPtr service,uint level,IntPtr buffer,uint size,out uint needed);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfigW(IntPtr service,uint type,uint start,uint error,string image,string group,IntPtr tag,string dependencies,string account,string password,string display);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool ChangeServiceConfig2W(IntPtr service,uint level,IntPtr value);
 [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
 static Exception Error(){return new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());}
 static IntPtr Open(bool write,out IntPtr manager){manager=OpenSCManagerW(null,null,1);if(manager==IntPtr.Zero)throw Error();IntPtr service=OpenServiceW(manager,"DevourVpnAgent",write?0x13U:1U);if(service==IntPtr.Zero){Exception error=Error();CloseServiceHandle(manager);manager=IntPtr.Zero;throw error;}return service;}
 static string ReadString(IntPtr buffer,int size,IntPtr value){if(value==IntPtr.Zero)return null;long offset=value.ToInt64()-buffer.ToInt64();if(offset<0||offset>=size)throw new InvalidOperationException("SCM string outside captured buffer");var text=new System.Text.StringBuilder();for(int i=(int)offset;i+1<size;i+=2){char c=(char)Marshal.ReadInt16(buffer,i);if(c=='\0')return text.ToString();text.Append(c);}throw new InvalidOperationException("Unterminated SCM string");}
 static IntPtr Query(IntPtr service,uint level,out int size){uint needed;bool first=level==0?QueryServiceConfigW(service,IntPtr.Zero,0,out needed):QueryServiceConfig2W(service,level,IntPtr.Zero,0,out needed);if(first||needed==0||needed>65536||Marshal.GetLastWin32Error()!=122)throw Error();size=(int)needed;IntPtr buffer=Marshal.AllocHGlobal(size);try{if(!(level==0?QueryServiceConfigW(service,buffer,(uint)size,out needed):QueryServiceConfig2W(service,level,buffer,(uint)size,out needed)))throw Error();return buffer;}catch{Marshal.FreeHGlobal(buffer);throw;}}
 public static DevourOwnedServiceSnapshot Capture(){IntPtr manager=IntPtr.Zero,service=IntPtr.Zero,buffer=IntPtr.Zero;try{
  service=Open(false,out manager);int size;buffer=Query(service,0,out size);Configuration config=(Configuration)Marshal.PtrToStructure(buffer,typeof(Configuration));var dependencies=new System.Collections.Generic.List<string>();IntPtr next=config.Dependencies;
  if(next!=IntPtr.Zero){while(true){string value=ReadString(buffer,size,next);if(value.Length==0)break;dependencies.Add(value);if(dependencies.Count>64)throw new InvalidOperationException("SCM dependency bound exceeded");next=IntPtr.Add(next,checked((value.Length+1)*2));}}
  Marshal.FreeHGlobal(buffer);buffer=IntPtr.Zero;buffer=Query(service,2,out size);Failures failures=(Failures)Marshal.PtrToStructure(buffer,typeof(Failures));if(failures.Count>32)throw new InvalidOperationException("SCM recovery action bound exceeded");var result=new DevourOwnedServiceSnapshot{Dependencies=dependencies.ToArray(),ResetPeriod=failures.Reset,RebootMessage=ReadString(buffer,size,failures.Reboot),Command=ReadString(buffer,size,failures.Command),ActionTypes=new uint[failures.Count],ActionDelays=new uint[failures.Count]};
  long offset=failures.Actions.ToInt64()-buffer.ToInt64();if(failures.Count!=0&&(offset<0||offset+(long)failures.Count*8>size))throw new InvalidOperationException("SCM action outside captured buffer");for(int i=0;i<result.ActionTypes.Length;i++){Action action=(Action)Marshal.PtrToStructure(IntPtr.Add(failures.Actions,i*8),typeof(Action));result.ActionTypes[i]=action.Type;result.ActionDelays[i]=action.Delay;}
  Marshal.FreeHGlobal(buffer);buffer=IntPtr.Zero;buffer=Query(service,4,out size);if(size<4)throw new InvalidOperationException("Invalid SCM failure flag");result.FailureOnNonCrash=Marshal.ReadInt32(buffer)!=0;Validate(result);return result;
 }finally{if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);if(service!=IntPtr.Zero)CloseServiceHandle(service);if(manager!=IntPtr.Zero)CloseServiceHandle(manager);}}
 public static void Validate(DevourOwnedServiceSnapshot snapshot){if(snapshot==null||snapshot.Dependencies==null||snapshot.Dependencies.Length>64||snapshot.ActionTypes==null||snapshot.ActionDelays==null||snapshot.ActionTypes.Length!=snapshot.ActionDelays.Length||snapshot.ActionTypes.Length>32)throw new ArgumentException("Invalid owned service snapshot");foreach(string value in snapshot.Dependencies){if(String.IsNullOrEmpty(value)||value.Length>256||value.IndexOf('\0')>=0)throw new ArgumentException("Invalid owned service dependency");}foreach(uint value in snapshot.ActionTypes)if(value>3)throw new ArgumentException("Invalid owned service recovery action");foreach(string value in new[]{snapshot.RebootMessage,snapshot.Command})if(value!=null&&(value.Length>32767||value.IndexOf('\0')>=0))throw new ArgumentException("Invalid owned service recovery string");}
 public static int RestoreBestEffortRecovery(DevourOwnedServiceSnapshot snapshot){Validate(snapshot);int recoveryError=0;IntPtr manager=IntPtr.Zero,service=IntPtr.Zero,actions=IntPtr.Zero,reboot=IntPtr.Zero,command=IntPtr.Zero,buffer=IntPtr.Zero;try{
  service=Open(true,out manager);string dependencies=String.Join("\0",snapshot.Dependencies)+"\0\0";if(!ChangeServiceConfigW(service,0xffffffff,0xffffffff,0xffffffff,null,null,IntPtr.Zero,dependencies,null,null,null))throw Error();
  reboot=Marshal.StringToHGlobalUni(snapshot.RebootMessage??String.Empty);command=Marshal.StringToHGlobalUni(snapshot.Command??String.Empty);actions=Marshal.AllocHGlobal(Math.Max(1,snapshot.ActionTypes.Length)*8);for(int i=0;i<snapshot.ActionTypes.Length;i++)Marshal.StructureToPtr(new Action{Type=snapshot.ActionTypes[i],Delay=snapshot.ActionDelays[i]},IntPtr.Add(actions,i*8),false);
  var failures=new Failures{Reset=snapshot.ResetPeriod,Reboot=reboot,Command=command,Count=(uint)snapshot.ActionTypes.Length,Actions=actions};buffer=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Failures)));Marshal.StructureToPtr(failures,buffer,false);if(!ChangeServiceConfig2W(service,2,buffer))recoveryError=Marshal.GetLastWin32Error();Marshal.FreeHGlobal(buffer);buffer=IntPtr.Zero;buffer=Marshal.AllocHGlobal(4);Marshal.WriteInt32(buffer,snapshot.FailureOnNonCrash?1:0);if(!ChangeServiceConfig2W(service,4,buffer)&&recoveryError==0)recoveryError=Marshal.GetLastWin32Error();return recoveryError;
 }finally{if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);if(actions!=IntPtr.Zero)Marshal.FreeHGlobal(actions);if(reboot!=IntPtr.Zero)Marshal.FreeHGlobal(reboot);if(command!=IntPtr.Zero)Marshal.FreeHGlobal(command);if(service!=IntPtr.Zero)CloseServiceHandle(service);if(manager!=IntPtr.Zero)CloseServiceHandle(manager);}}
 public static void Restore(DevourOwnedServiceSnapshot snapshot){int error=RestoreBestEffortRecovery(snapshot);if(error!=0)throw new System.ComponentModel.Win32Exception(error);}
 public static int RestoreBestEffortRecovery(string[] dependencies,uint reset,string reboot,string command,uint[] types,uint[] delays,bool flag){return RestoreBestEffortRecovery(new DevourOwnedServiceSnapshot{Dependencies=dependencies,ResetPeriod=reset,RebootMessage=reboot,Command=command,ActionTypes=types,ActionDelays=delays,FailureOnNonCrash=flag});}
 public static void Restore(string[] dependencies,uint reset,string reboot,string command,uint[] types,uint[] delays,bool flag){Restore(new DevourOwnedServiceSnapshot{Dependencies=dependencies,ResetPeriod=reset,RebootMessage=reboot,Command=command,ActionTypes=types,ActionDelays=delays,FailureOnNonCrash=flag});}
}
