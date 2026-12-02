using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

// Read-only export admission. Never invoke an inventoried function or load an
// engine DLL: system modules are opened by absolute System32 path, engine PE
// export tables are read as bytes. No process/service/PnP/network operations.
public static class WindowsNativeEntryPointsTests {
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern uint SetErrorMode(uint mode);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern IntPtr LoadLibraryExW(string path,IntPtr file,uint flags);
 [DllImport("kernel32.dll",CharSet=CharSet.Ansi,ExactSpelling=true,SetLastError=true)] static extern IntPtr GetProcAddress(IntPtr module,string name);
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern bool FreeLibrary(IntPtr module);
 static readonly Regex Import=new Regex(@"\[(?:(?:System\.)?Runtime\.InteropServices\.)?DllImport(?:Attribute)?\s*\(\s*""(?<dll>[^""]+)""(?<options>.*?)\)\s*\]\s*(?:(?:public|private|protected|internal|static|unsafe|extern|new)\s+)*[\w.<>\[\]]+\s+(?<method>\w+)\s*\(",RegexOptions.Singleline);
 static readonly Regex Lookup=new Regex(@"GetProcAddress\s*\(\s*(?:GetModuleHandleW\s*\(\s*L?""(?<dll>[^""]+)""\s*\)|(?<module>\w+))\s*,\s*""(?<entry>[^""]+)""\s*\)");
 static readonly Dictionary<string,IntPtr> Modules=new Dictionary<string,IntPtr>(StringComparer.OrdinalIgnoreCase);
 static int imports,lookups,engineEntries,files;
 static void Require(bool value,string why){if(!value)throw new InvalidDataException(why);}
 static int Line(string text,int position){int n=1;for(int i=0;i<position;i++)if(text[i]=='\n')n++;return n;}
 static string SystemExport(string dll,string entry,bool exact,bool unicode){
  Require(Regex.IsMatch(dll,@"^[A-Za-z0-9._-]+\.dll$"),"Non-system import needs explicit classification: "+dll);
  IntPtr module;
  if(!Modules.TryGetValue(dll,out module)){
   module=LoadLibraryExW(Path.Combine(Environment.SystemDirectory,dll),IntPtr.Zero,0x800);
   Require(module!=IntPtr.Zero,"Cannot open system DLL "+dll+"; win32="+Marshal.GetLastWin32Error());Modules.Add(dll,module);
  }
  if(!exact&&unicode&&GetProcAddress(module,entry+"W")!=IntPtr.Zero)return entry+"W";
  if(GetProcAddress(module,entry)!=IntPtr.Zero)return entry;
  if(!exact&&!unicode&&GetProcAddress(module,entry+"A")!=IntPtr.Zero)return entry+"A";
  throw new EntryPointNotFoundException(dll+"!"+entry+"; win32="+Marshal.GetLastWin32Error());
 }
 static IEnumerable<string> Sources(string directory,bool root){
  foreach(string path in Directory.GetFiles(directory)){
   string ext=Path.GetExtension(path).ToLowerInvariant();
   if(ext==".cs"||ext==".ps1"||ext==".psm1"||ext==".cpp"||ext==".h"||ext==".hpp"||ext==".c"){
    Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"Refusing source file reparse point: "+path);
    Require(new FileInfo(path).Length<=16L*1024*1024,"Source file size bound: "+path);yield return path;
   }
  }
  foreach(string path in Directory.GetDirectories(directory)){
   string name=Path.GetFileName(path).ToLowerInvariant();
   if(name=="out"||name=="build"||name==".git"||name==".vs"||name=="node_modules"||name=="secrets"||(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)continue;
   // Owner audit snapshots are not shipped sources. Only this root-level
   // directory is excluded; production subdirectories with the same name count.
   if(root&&name=="roadmap-work")continue;
   foreach(string child in Sources(path,false))yield return child;
  }
 }
 static void CheckSourceEnumeration(string root){
  string output=Path.Combine(root,"out");Directory.CreateDirectory(output);
  Require((File.GetAttributes(output)&FileAttributes.ReparsePoint)==0,"Refusing fixture output reparse point: "+output);
  string fixture=Path.GetFullPath(Path.Combine(output,"native-entrypoints-sources-"+Guid.NewGuid().ToString("N")));
  Require(fixture.StartsWith(Path.GetFullPath(output)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase),"Source fixture must stay under output directory");
  Directory.CreateDirectory(fixture);
  try{
   string[] included={"root.cpp","src/live.cpp","src/roadmap-work/nested.h","baseline/kept.cpp"};
   var expected=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(string relative in included){
    string path=Path.Combine(fixture,relative.Replace('/',Path.DirectorySeparatorChar));
    Directory.CreateDirectory(Path.GetDirectoryName(path));File.WriteAllText(path,"// source enumeration fixture");expected.Add(path);
   }
   string snapshot=Path.Combine(fixture,"roadmap-work","baseline","snapshot.cpp");
   Directory.CreateDirectory(Path.GetDirectoryName(snapshot));File.WriteAllText(snapshot,"// audit snapshot fixture");
   var actual=new HashSet<string>(Sources(fixture,true),StringComparer.OrdinalIgnoreCase);
   Require(actual.SetEquals(expected),"Source inventory scope changed: root roadmap-work must be excluded while production and nested roadmap-work sources remain included");
   Console.WriteLine("PASS source enumeration: root audit snapshots excluded; production and nested roadmap-work sources included");
  }finally{
   // fixture is a unique directory checked above to be inside this checkout's out.
   Directory.Delete(fixture,true);
  }
 }
 static uint U32(byte[] data,int p){Require(p>=0&&p<=data.Length-4,"PE bounds");return BitConverter.ToUInt32(data,p);}
 static int Offset(byte[] data,int table,int count,uint rva){
  for(int i=0;i<count;i++){int s=table+i*40;uint start=U32(data,s+12),size=Math.Max(U32(data,s+8),U32(data,s+16));
   if(rva>=start&&(ulong)rva<(ulong)start+size){long p=(long)U32(data,s+20)+rva-start;Require(p>=0&&p<data.Length,"PE RVA bounds");return (int)p;}}
  throw new InvalidDataException("Unmapped PE RVA");
 }
 static HashSet<string> EngineExports(string path){
  Require(File.Exists(path),"Configured engine DLL missing: "+path);
  Require(new FileInfo(path).Length<=256L*1024*1024,"Engine PE size bound");byte[] b=File.ReadAllBytes(path);
  Require(b.Length>=64&&b[0]=='M'&&b[1]=='Z',"Engine DOS header");int pe=checked((int)U32(b,60));Require(U32(b,pe)==0x4550,"Engine PE signature");
  int count=BitConverter.ToUInt16(b,pe+6),optional=pe+24,size=BitConverter.ToUInt16(b,pe+20),table=optional+size;
  int magic=BitConverter.ToUInt16(b,optional),directory=optional+(magic==0x20b?112:96);Require(magic==0x20b||magic==0x10b,"Engine PE optional header");
  int export=Offset(b,table,count,U32(b,directory));uint names=U32(b,export+24);Require(names<=100000,"Engine export count");
  int nameTable=Offset(b,table,count,U32(b,export+32));var result=new HashSet<string>(StringComparer.Ordinal);
  for(uint i=0;i<names;i++){int p=Offset(b,table,count,U32(b,checked(nameTable+(int)i*4))),end=p;while(end<b.Length&&end-p<1024&&b[end]!=0)end++;Require(end<b.Length&&end-p<1024,"Engine export name bound");result.Add(System.Text.Encoding.ASCII.GetString(b,p,end-p));}
  return result;
 }
 public static int Main(string[] args){
  SetErrorMode(0x8003); // Must precede all loader work; no child processes.
  try{
   Require(args.Length==3,"Expected source root, configured WG DLL, configured AWG DLL");
   string root=Path.GetFullPath(args[0]).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
   CheckSourceEnumeration(root);
   HashSet<string> wg=args[1].Length==0?null:EngineExports(args[1]),awg=args[2].Length==0?null:EngineExports(args[2]);
   foreach(string path in Sources(root,true)){
    string relative=path.Substring(root.Length).Replace('\\','/'),text=File.ReadAllText(path);files++;
    MatchCollection declarations=Import.Matches(text);
    // Every declaration-shaped occurrence must parse, including PS here-strings.
    int advertised=Regex.Matches(text,@"\[(?:(?:System\.)?Runtime\.InteropServices\.)?DllImport(?:Attribute)?\s*\(").Count;
    Require(advertised==declarations.Count,"Unparsed DllImport in "+relative);
    foreach(Match m in declarations){string options=m.Groups["options"].Value,entry=m.Groups["method"].Value;
     Match named=Regex.Match(options,@"EntryPoint\s*=\s*""([^""]+)""");if(named.Success)entry=named.Groups[1].Value;
     string dll=m.Groups["dll"].Value,resolved=SystemExport(dll,entry,Regex.IsMatch(options,@"ExactSpelling\s*=\s*true"),Regex.IsMatch(options,@"CharSet\s*=\s*(?:[\w.]+\.)?Unicode\b"));imports++;
     Console.WriteLine("SYSTEM\t"+relative+":"+Line(text,m.Index)+"\t"+dll+"!"+resolved);
    }
    string ext=Path.GetExtension(path).ToLowerInvariant();if(ext!=".cpp"&&ext!=".h"&&ext!=".hpp"&&ext!=".c")continue;
    MatchCollection literals=Lookup.Matches(text);int calls=Regex.Matches(text,@"\bGetProcAddress\s*\(").Count;
    foreach(Match m in literals){string entry=m.Groups["entry"].Value,dll=m.Groups["dll"].Value;
     if(relative=="tests/unit/WindowsMinimumBuildRealOsTests.cpp" && m.Groups["module"].Value=="guard" && entry=="DevourCheckWindowsVersion"){
      // This is our freshly built/shipped DLL, not a system import. Its real
      // export and invocation are the mandatory windows-minimum-build-real-os
      // regression after the Guard build (checking it here would be circular).
      Console.WriteLine("PRODUCT_READONLY\t"+relative+":"+Line(text,m.Index)+"\tDevourMsiGuard!"+entry+"; checked by windows-minimum-build-real-os");lookups++;continue;
     }
     if(dll.Length==0&&relative=="src/agent/windows/WindowsAmneziaWireGuardTunnelLibrary.cpp"){
      if(awg!=null)Require(awg.Contains(entry),"AWG export missing: "+entry);else Console.WriteLine("UNCONFIGURED optional AWG DLL: "+entry);engineEntries++;
     }else{
      if(dll.Length==0){
       string context=text.Substring(Math.Max(0,m.Index-700),Math.Min(m.Index,700));
       if(relative=="packaging/windows/DevourMsiGuard.cpp"&&context.Contains("cfgmgr32.dll"))dll="cfgmgr32.dll";
       else if(relative=="src/agent/windows/WindowsForeignVpnClassifier.h"&&context.Contains("rasapi32.dll")&&
        (entry=="RasEnumConnectionsW"||entry=="RasGetProjectionInfoW"))dll="rasapi32.dll";
       else if((relative=="src/agent/windows/WindowsInverseDnsNative.cpp"||relative=="src/agent/windows/WindowsProfileDnsPolicy.cpp")&&
        (entry=="CreateTransaction"||entry=="CommitTransaction"))dll="KtmW32.dll";
       else if((relative=="src/agent/windows/WindowsInverseDnsNative.cpp"||relative=="src/agent/windows/WindowsProfileDnsPolicy.cpp")&&
        entry=="DnsFlushResolverCache")dll="dnsapi.dll";
       else throw new InvalidDataException("Unclassified GetProcAddress in "+relative);
      }
      Console.WriteLine("SYSTEM\t"+relative+":"+Line(text,m.Index)+"\t"+dll+"!"+SystemExport(dll,entry,true,false));
     }lookups++;
    }
    int dynamic=0;
    if(relative=="src/agent/windows/WindowsWireGuardNtAdapter.cpp"){
     MatchCollection names=Regex.Matches(text,@"resolve<[^>]+>\s*\(\s*module\s*,\s*""([^""]+)""");Require(names.Count>0,"WG wrapper inventory empty");
     foreach(Match m in names){string entry=m.Groups[1].Value;if(wg!=null)Require(wg.Contains(entry),"WG export missing: "+entry);else Console.WriteLine("UNCONFIGURED optional WG DLL: "+entry);engineEntries++;}
     Require(Regex.Matches(text,@"GetProcAddress\s*\(\s*module\s*,\s*name\s*\)").Count==1,"WG dynamic wrapper changed");dynamic=1;
    }
    if(relative=="src/agent/windows/WindowsWireGuardRoutingRules.cpp"){
     // WG/AWG regexp rules use the system ICU (icu.dll; icuin.dll on 1809).
     MatchCollection names=Regex.Matches(text,@"find<[^>]+>\s*\(\s*""([^""]+)""");Require(names.Count>0,"ICU regex inventory empty");
     foreach(Match m in names){string entry=m.Groups[1].Value;
      Console.WriteLine("SYSTEM\t"+relative+":"+Line(text,m.Index)+"\ticu.dll!"+SystemExport("icu.dll",entry,true,false));lookups++;}
     Require(Regex.Matches(text,@"GetProcAddress\s*\(\s*module_\s*,\s*name\s*\)").Count==1,"ICU dynamic wrapper changed");dynamic=1;
    }
    Require(calls==literals.Count+dynamic,"Unclassified dynamic GetProcAddress in "+relative);
   }
   Require(imports>60&&lookups>=6&&engineEntries>=12,"Native entry point inventory unexpectedly incomplete");
   Console.WriteLine("PASS real exports: files="+files+" DllImport="+imports+" literal GetProcAddress="+lookups+" engine entries="+engineEntries+"; no inventoried function invoked");return 0;
  }catch(Exception e){Console.Error.WriteLine("FAIL native exports: "+e.GetType().Name+": "+e.Message);return 1;}
  finally{foreach(IntPtr module in Modules.Values)FreeLibrary(module);}
 }
}
