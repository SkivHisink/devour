using System;
using System.ServiceProcess;

// Inert ServiceController-shaped boundary: no SCM or other Windows IO.
// Time is logical; the production loop still owns all control decisions.
public sealed class WindowsCl1ServiceFixture {
 public ServiceControllerStatus Status { get; private set; }
 public ServiceControllerStatus Settled { get; private set; }
 public int StartCalls { get; private set; }
 public int StopCalls { get; private set; }
 public double StartSeconds { get; private set; }
 public double StopSeconds { get; private set; }
 public WindowsCl1ServiceFixture(string state,string settled) {
  Status=(ServiceControllerStatus)Enum.Parse(typeof(ServiceControllerStatus),state);
  Settled=(ServiceControllerStatus)Enum.Parse(typeof(ServiceControllerStatus),settled);
 }
 public void Refresh() { }
 public void Start() {
  if(Status!=ServiceControllerStatus.Stopped) throw new InvalidOperationException("START sent while service pending");
  ++StartCalls;Status=ServiceControllerStatus.Running;
 }
 public void Stop() {
  if(Status!=ServiceControllerStatus.Running) throw new InvalidOperationException("STOP sent while service START/STOP_PENDING");
  ++StopCalls;Status=ServiceControllerStatus.StopPending;
 }
 public void WaitForStatus(ServiceControllerStatus target,TimeSpan timeout) {
  if(target==ServiceControllerStatus.Running&&Status==ServiceControllerStatus.StartPending) {
   if(timeout.TotalSeconds<=0||timeout.TotalSeconds>1) throw new InvalidOperationException("START_PENDING wait exceeds bounded slice");
   StartSeconds+=timeout.TotalSeconds;
   if(StartSeconds>=30) Status=Settled;
   if(Status!=ServiceControllerStatus.Running) throw new System.ServiceProcess.TimeoutException("inert startup slice elapsed");
  } else if(target==ServiceControllerStatus.Stopped) {
   if(timeout.TotalSeconds!=30) throw new InvalidOperationException("STOP_PENDING lacks its 30-second deadline");
   StopSeconds=30;Status=ServiceControllerStatus.Stopped;
  } else if(Status!=ServiceControllerStatus.Running||timeout.TotalSeconds!=105) {
   throw new InvalidOperationException("Unsafe start wait");
  }
 }
}
