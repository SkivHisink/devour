package net

import "sync/atomic"

// SourceProcessIdentity is a captured userspace owner-table observation. It is
// not kernel packet attribution. Creation time prevents PID reuse from reviving
// a previous process's routed UDP association.
type SourceProcessIdentity struct {
	PID          int
	Name         string
	AbsolutePath string
	StartedAt    uint64
	Unresolved   bool
}

type ProcessRoutingWitness struct {
	Process SourceProcessIdentity
	Epoch   string
}

type processRoutingCapture struct {
	capture func(Destination, Destination) ProcessRoutingWitness
}

var routingProcessCapture atomic.Pointer[processRoutingCapture]

// RegisterProcessRoutingCapture is used only by the agent's fixed process
// selectors. It supplies a witness before each UDP packet enters a cached flow.
func RegisterProcessRoutingCapture(capture func(Destination, Destination) ProcessRoutingWitness) {
	routingProcessCapture.Store(&processRoutingCapture{capture: capture})
}

func CaptureRoutingProcess(source, destination Destination) (ProcessRoutingWitness, bool) {
	if capture := routingProcessCapture.Load(); capture != nil && capture.capture != nil {
		return capture.capture(source, destination), true
	}
	return ProcessRoutingWitness{}, false
}
