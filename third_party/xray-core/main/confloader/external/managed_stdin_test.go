package external

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/xtls/xray-core/main/confloader"
)

func TestManagedStdinFrameLeavesLifetimeSignalUnread(t *testing.T) {
	config := []byte(`{"log":{"loglevel":"warning"}}`)
	frame := make([]byte, 4)
	binary.LittleEndian.PutUint32(frame, uint32(len(config)))
	frame = append(frame, config...)
	frame = append(frame, 1)
	reader := bytes.NewReader(frame)
	got, err := readManagedStdinConfiguration(reader)
	if err != nil || !bytes.Equal(got, config) {
		t.Fatalf("managed frame did not produce the exact bounded configuration: %v", err)
	}
	var stop [1]byte
	if _, err := io.ReadFull(reader, stop[:]); err != nil || stop[0] != 1 {
		t.Fatal("configuration reader consumed the later lifetime signal")
	}
}

func TestManagedStdinRejectsTruncationAndUnboundedFrames(t *testing.T) {
	for _, size := range []uint32{0, confloader.MaximumManagedConfigurationBytes + 1, ^uint32(0)} {
		frame := make([]byte, 4)
		binary.LittleEndian.PutUint32(frame, size)
		if _, err := readManagedStdinConfiguration(bytes.NewReader(frame)); err == nil {
			t.Fatalf("unbounded frame length %d was accepted", size)
		}
	}
	for _, frame := range [][]byte{{}, {1}, {1, 0, 0}, {2, 0, 0, 0, '{'}} {
		if _, err := readManagedStdinConfiguration(bytes.NewReader(frame)); err == nil {
			t.Fatal("truncated managed configuration was accepted")
		}
	}
}

func TestManagedStdinAcceptsMaximumApplicationFrameWithoutReadingLifetime(t *testing.T) {
	config := bytes.Repeat([]byte{'x'}, confloader.MaximumManagedConfigurationBytes)
	frame := make([]byte, 4)
	binary.LittleEndian.PutUint32(frame, uint32(len(config)))
	frame = append(frame, config...)
	frame = append(frame, 1)
	reader := bytes.NewReader(frame)
	got, err := readManagedStdinConfiguration(reader)
	if err != nil || !bytes.Equal(got, config) || reader.Len() != 1 {
		t.Fatal("maximum bounded application policy was truncated or consumed its lifetime signal")
	}
}
