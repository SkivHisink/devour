package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStdioArgumentsAndBoundedInput(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"--stdio-json-v1", "secret-argument"}} {
		requireFailure(t, exchange(context.Background(), args, strings.NewReader("{}")), "invalid_request")
	}
	for _, body := range []string{"", "{}", "{} {}", strings.Repeat("x", maxInput+1)} {
		requireFailure(t, exchange(context.Background(), []string{"--stdio-json-v1"}, strings.NewReader(body)), "invalid_request")
	}
}

func TestStdioEOFDeadline(t *testing.T) {
	read, write := io.Pipe()
	defer read.Close()
	defer write.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	requireFailure(t, exchange(ctx, []string{"--stdio-json-v1"}, read), "deadline")
}

func TestFailureJSONContainsOnlyFixedMetadata(t *testing.T) {
	response := exchange(context.Background(), []string{"--stdio-json-v1"}, strings.NewReader(`{"secret":"must-never-echo"}`))
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, []byte(`{"schema":1,"status":0,"headers":[],"body_base64":"","error_code":"invalid_request"}`)) {
		t.Fatal("fixed error schema changed or input leaked")
	}
}

func TestSchema2DiagnosticsJSONContainsFixedNumericShape(t *testing.T) {
	stats := newUDPDiagnostics(udpSocketModeRouteConnected)
	stats.fail(udpFailureSocketOpen)
	encoded, err := json.Marshal(stats.failure("route_unavailable", true))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	expected := []string{"schema", "status", "headers", "body_base64", "error_code", "udp_sent_datagrams",
		"udp_write_attempts", "udp_write_errors", "udp_raw_received_datagrams", "udp_accepted_datagrams",
		"udp_rejected_peer_datagrams", "udp_first_sent_ms", "udp_first_raw_received_ms", "udp_first_accepted_ms",
		"udp_socket_mode", "udp_failure_stage"}
	if len(fields) != len(expected) {
		t.Fatalf("schema2 diagnostic field count changed: %s", encoded)
	}
	for _, name := range expected {
		if _, ok := fields[name]; !ok {
			t.Fatalf("schema2 diagnostic field missing: %s", name)
		}
	}
	for _, name := range expected[5:] {
		var value uint64
		if err := json.Unmarshal(fields[name], &value); err != nil {
			t.Fatalf("diagnostic field %s is not numeric", name)
		}
	}
	if !bytes.Contains(encoded, []byte(`"udp_socket_mode":2`)) ||
		!bytes.Contains(encoded, []byte(`"udp_failure_stage":1`)) {
		t.Fatal("socket mode or socket-open failure stage was not encoded")
	}
}

func TestSchema2DiagnosticsSnapshotPreservesCounterInvariants(t *testing.T) {
	stats := newUDPDiagnostics(udpSocketModeRouteConnected)
	stats.writeAttempts.Store(2)
	stats.writeErrors.Store(1)
	stats.sent.Store(2)
	stats.rawReceived.Store(3)
	stats.accepted.Store(2)
	stats.rejected.Store(1)
	response := stats.failure("deadline", true)
	if response.UDPSentDatagrams > response.UDPWriteAttempts ||
		response.UDPWriteErrors > response.UDPWriteAttempts ||
		response.UDPAcceptedDatagrams+response.UDPRejectedDatagrams > response.UDPRawReceivedDatagrams {
		t.Fatal("diagnostic snapshot violates schema2 counter invariants")
	}
}
