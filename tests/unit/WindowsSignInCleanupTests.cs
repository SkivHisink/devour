using System;
using System.Collections.Generic;
using System.IO;
public static class WindowsSignInCleanupTests {
 sealed class Hive : IDevourSignInHive {
  internal string Value;internal uint Kind=1;internal int Deleted,Closed;internal bool DeleteFailure,CloseFailure;
  public string ReadRunValue(out uint kind){kind=Kind;return Value;}
  public void DeleteRunValue(){if(DeleteFailure)throw new IOException("fixture delete denied; Win32=5");Deleted++;Value=null;}
  public void Dispose(){Closed++;if(CloseFailure)throw new IOException("fixture unload busy; Win32=170");}
 }
 sealed class Backend : IDevourSignInCleanupBackend {
  internal readonly List<DevourSignInProfile> Items=new List<DevourSignInProfile>();internal readonly Dictionary<string,Hive> Hives=new Dictionary<string,Hive>();internal readonly List<string> Opened=new List<string>();internal string RefuseSid;
  public IEnumerable<DevourSignInProfile> Profiles(){return Items;}
  public IDevourSignInHive Open(DevourSignInProfile profile){Opened.Add(profile.Sid);if(profile.Sid==RefuseSid)throw new IOException("fixture profile reparse refused; Win32=4390");Hive value;return Hives.TryGetValue(profile.Sid,out value)?value:null;}
  internal Hive Add(int id,string command,uint kind){string sid="S-1-5-21-10-20-30-"+id;Items.Add(new DevourSignInProfile{Sid=sid,Directory=@"C:\fixture-only\user"+id});var hive=new Hive{Value=command,Kind=kind};Hives.Add(sid,hive);return hive;}
 }
 static void Require(bool value,string why){if(!value)throw new IOException(why);}
 public static void Run(){
  const string command="\"C:\\Program Files\\Devour\\bin\\Devour.exe\" --at-sign-in";
  var backend=new Backend();var loaded=backend.Add(1001,command,1);var unloaded=backend.Add(1002,command.ToUpperInvariant(),1);
  var extra=backend.Add(1003,command+" --other",1);var foreign=backend.Add(1004,"\"C:\\other\\app.exe\" --at-sign-in",1);var expanded=backend.Add(1005,command,2);
  string[] errors=DevourSignInCleanupNative.CleanupProfiles(backend,command);
  Require(errors.Length==0&&loaded.Deleted==1&&unloaded.Deleted==1,"Exact loaded/unloaded profile commands were not selected");
  Require(extra.Deleted==0&&foreign.Deleted==0&&expanded.Deleted==0,"Cleanup selected a foreign/type-mismatched Run command");
  foreach(var hive in backend.Hives.Values)Require(hive.Closed==1,"Profile hive lease was not closed once");
  backend=new Backend();var denied=backend.Add(1001,command,1);denied.DeleteFailure=true;var busy=backend.Add(1002,command,1);busy.CloseFailure=true;backend.Add(1003,command,1);backend.RefuseSid="S-1-5-21-10-20-30-1003";
  errors=DevourSignInCleanupNative.CleanupProfiles(backend,command);
  Require(errors.Length==3&&errors[0].Contains("SID=S-1-5-21-10-20-30-1001")&&errors[0].Contains("Win32=5")&&errors[1].Contains("Win32=170")&&errors[2].Contains("NTUSER.DAT"),"Own cleanup failures lost exact SID/hive/native cause");
  Require(denied.Deleted==0&&denied.Closed==1&&busy.Closed==1,"A failure became success or leaked the hive lease");
  backend=new Backend();backend.Items.Add(new DevourSignInProfile{Sid="S-1-5-18",Directory=@"C:\fixture-only\system"});backend.Add(1001,command,1);backend.Items.Add(backend.Items[1]);
  errors=DevourSignInCleanupNative.CleanupProfiles(backend,command);Require(errors.Length==2&&backend.Opened.Count==1,"Non-user/duplicate SID reached native hive open");
  Console.WriteLine("PASS C32: actual native cleanup coordinator selects exact REG_SZ commands for both profile states; foreign/type/argv preserved; deletion/unload/ownership failures remain precise debt; no registry API invoked");
 }
}
