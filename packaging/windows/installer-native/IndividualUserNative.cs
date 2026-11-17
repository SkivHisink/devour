using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.AccessControl;
using Microsoft.Win32;
public sealed class DevourUserEvidence {
 public bool Canonical,Local,NormalSamUser,Disabled,NonUser,ProtectedProfile,InteractiveUser,RetainedUserProof;
}
public static class DevourIndividualUserNative {
 [StructLayout(LayoutKind.Sequential)] struct USER0 {public IntPtr name;}
 [StructLayout(LayoutKind.Sequential)] struct USER23 {public IntPtr name,full,comment;public uint flags;public IntPtr sid;}
 [StructLayout(LayoutKind.Sequential)] struct LUID {public uint low;public int high;}
 [StructLayout(LayoutKind.Sequential)] struct US {public ushort length,max;public IntPtr buffer;}
 [StructLayout(LayoutKind.Sequential)] struct SESSION {public uint size;public LUID id;public US name,domain,package;public uint type,session;public IntPtr sid;}
 [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserEnum(string server,uint level,uint filter,out IntPtr buffer,uint size,out uint read,out uint total,ref uint resume);
 [DllImport("netapi32.dll",CharSet=CharSet.Unicode)] static extern uint NetUserGetInfo(string server,string name,uint level,out IntPtr buffer);
 [DllImport("netapi32.dll")] static extern uint NetApiBufferFree(IntPtr buffer);
 [DllImport("secur32.dll")] static extern int LsaEnumerateLogonSessions(out uint count,out IntPtr ids);
 [DllImport("secur32.dll")] static extern int LsaGetLogonSessionData(ref LUID id,out IntPtr data);
 [DllImport("secur32.dll")] static extern int LsaFreeReturnBuffer(IntPtr buffer);
 [DllImport("advapi32.dll")] static extern int LsaOpenPolicy(IntPtr server,ref OBJECT_ATTRIBUTES attrs,uint access,out IntPtr policy);
 [DllImport("advapi32.dll")] static extern int LsaQueryInformationPolicy(IntPtr policy,int cls,out IntPtr data);
 [DllImport("advapi32.dll")] static extern int LsaClose(IntPtr policy);
 [DllImport("advapi32.dll")] static extern int LsaFreeMemory(IntPtr buffer);
 [StructLayout(LayoutKind.Sequential)] struct OBJECT_ATTRIBUTES {public uint length;public IntPtr root,name;public uint attrs;public IntPtr sd,qos;}
 [StructLayout(LayoutKind.Sequential)] struct ACCOUNT_DOMAIN {public US name;public IntPtr sid;}
 static bool TrustedRegistrySid(string sid,bool systemObject) {
  return sid=="S-1-5-18"||sid=="S-1-5-32-544"||sid=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"||
   (systemObject&&DevourInstallLogNative.JoinedDomainAdministratorsSid!=null&&sid==DevourInstallLogNative.JoinedDomainAdministratorsSid);
 }
 public static bool ProtectedRegistry(RegistryKey key) {return ProtectedRegistry(key,false);}
 static bool ProtectedRegistry(RegistryKey key,bool systemObject) {
  var security=key.GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
  var raw=new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(),0);
  if(raw.DiscretionaryAcl==null||raw.DiscretionaryAcl.Count==0)return false;
  string owner=security.GetOwner(typeof(SecurityIdentifier)).Value;
  if(!TrustedRegistrySid(owner,systemObject))return false;
  foreach(GenericAce entry in raw.DiscretionaryAcl){
   if((entry.AceFlags&AceFlags.InheritOnly)!=0)continue;
   var rule=entry as CommonAce;if(rule==null||rule.IsCallback)return false;
   if(rule.AceQualifier==AceQualifier.AccessDenied)continue;
   if(rule.AceQualifier!=AceQualifier.AccessAllowed)return false;
   if(!TrustedRegistrySid(rule.SecurityIdentifier.Value,systemObject)&&(unchecked((uint)rule.AccessMask)&0x500D0026U)!=0)return false;
  }return true;
 }
 public static bool Profile(string sid) {
  using(var baseKey=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
  using(var key=baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+sid)) {
   if(key==null || !ProtectedRegistry(key,true))return false;
   var path=key.GetValue("ProfileImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
   if(String.IsNullOrEmpty(path)||path.Length>32767)return false;
   string name=System.IO.Path.GetFileName(path.TrimEnd('\\'));
   return name!=""&&!name.EndsWith("$",StringComparison.Ordinal)&&!String.Equals(name,"systemprofile",StringComparison.OrdinalIgnoreCase)&&!String.Equals(name,"LocalService",StringComparison.OrdinalIgnoreCase)&&!String.Equals(name,"NetworkService",StringComparison.OrdinalIgnoreCase);
  }
 }
 public static DevourUserEvidence Observe(string sid) {
  var e=new DevourUserEvidence();SecurityIdentifier parsed;
  try {parsed=new SecurityIdentifier(sid);e.Canonical=parsed.Value==sid && System.Text.RegularExpressions.Regex.IsMatch(sid,@"^S-1-(5-21|12-1)-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$");}catch{return e;}
  if(e.Canonical){bool nonzero=false;string[] parts=sid.Split('-');for(int j=4;j<8;j++){uint value;if(!UInt32.TryParse(parts[j],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out value)||(value==0&&parts[2]=="5"))e.Canonical=false;nonzero=nonzero||value!=0;}e.Canonical=e.Canonical&&nonzero;}
  if(!e.Canonical)return e;
  // Local SAM domain prefix from local LSA policy, no DNS/DC lookup.
  IntPtr policy=IntPtr.Zero,data=IntPtr.Zero;var attrs=new OBJECT_ATTRIBUTES();attrs.length=(uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
  try{if(LsaOpenPolicy(IntPtr.Zero,ref attrs,1,out policy)!=0)return e;
   if(LsaQueryInformationPolicy(policy,5,out data)!=0)return e;
   var domain=(ACCOUNT_DOMAIN)Marshal.PtrToStructure(data,typeof(ACCOUNT_DOMAIN));
   if(domain.sid==IntPtr.Zero)return e;e.Local=sid.StartsWith(new SecurityIdentifier(domain.sid).Value+"-",StringComparison.Ordinal);
  }finally{if(data!=IntPtr.Zero)LsaFreeMemory(data);if(policy!=IntPtr.Zero)LsaClose(policy);}
  if(e.Local){uint resume=0,read,total,pages=0;
   do{IntPtr users;uint result=NetUserEnum(null,0,2,out users,32768,out read,out total,ref resume);
    try{if((result!=0&&result!=234)||read>1024||total>1024||++pages>32)return e;
     for(uint i=0;i<read;i++){var row=(USER0)Marshal.PtrToStructure(IntPtr.Add(users,(int)i*Marshal.SizeOf(typeof(USER0))),typeof(USER0));IntPtr u;
      if(NetUserGetInfo(null,Marshal.PtrToStringUni(row.name),23,out u)!=0)continue;
      try{var info=(USER23)Marshal.PtrToStructure(u,typeof(USER23));if(info.sid!=IntPtr.Zero&&new SecurityIdentifier(info.sid).Value==sid){e.NormalSamUser=(info.flags&0x200)!=0;e.Disabled=(info.flags&2)!=0;e.NonUser=!e.NormalSamUser;return e;}}finally{NetApiBufferFree(u);}
     }
    }finally{if(users!=IntPtr.Zero)NetApiBufferFree(users);}if(result==0)break;
   }while(true);e.NonUser=true;return e;
  }
  e.ProtectedProfile=Profile(sid);if(!e.ProtectedProfile)return e;
  uint count;IntPtr ids;if(LsaEnumerateLogonSessions(out count,out ids)!=0)return e;
  try{if(count>65536)return e;for(uint i=0;i<count;i++){var id=(LUID)Marshal.PtrToStructure(IntPtr.Add(ids,(int)i*Marshal.SizeOf(typeof(LUID))),typeof(LUID));IntPtr session;
    if(LsaGetLogonSessionData(ref id,out session)!=0||session==IntPtr.Zero)continue;
    try{var s=(SESSION)Marshal.PtrToStructure(session,typeof(SESSION));if(s.sid==IntPtr.Zero||new SecurityIdentifier(s.sid).Value!=sid)continue;
     string name=s.name.buffer==IntPtr.Zero?"":Marshal.PtrToStringUni(s.name.buffer,s.name.length/2);
     if(name.EndsWith("$",StringComparison.Ordinal)){e.NonUser=true;continue;}
     if(name.Length>0&&(s.type==2||s.type==10||s.type==11||s.type==12||s.type==13))e.InteractiveUser=true;
    }finally{LsaFreeReturnBuffer(session);}
   }
  }finally{LsaFreeReturnBuffer(ids);}return e;
 }
}
