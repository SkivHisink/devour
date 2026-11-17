using System;
using System.Runtime.InteropServices;
using System.Threading;
public static class WindowsCl1InertProcess {
 [DllImport("kernel32.dll",ExactSpelling=true)] static extern uint SetErrorMode(uint mode);
 public static int Main(string[] args){
  SetErrorMode(0x8003);
  if(args.Length==1&&args[0]=="ok"){Console.WriteLine("RB_CL1_INERT_OK");return 0;}
  if(args.Length==1&&args[0]=="delay"){Thread.Sleep(200);Console.WriteLine("RB_CL1_INERT_DONE");return 0;}
  Console.Error.WriteLine("RB_CL1_INERT_BAD_ARGUMENT");return 37;
 }
}
