package control

import (
	"bytes"
	"slices"
	"testing"
)

func TestFramingAndDecodeRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := FibPush{
		Epoch: 7,
		Entries: []FibEntry{
			{
				Prefix:      "10.200.1.0/24",
				DstNodeID:   1,
				PrimaryPath: []uint8{101, 1},
				BackupPath:  []uint8{102, 1},
			},
		},
	}
	if err := WriteMessage(&buf, MsgFibPush, in); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	env, err := ReadEnvelope(&buf)
	if err != nil {
		t.Fatalf("ReadEnvelope: %v", err)
	}
	if env.Type != MsgFibPush {
		t.Fatalf("type mismatch: %q", env.Type)
	}
	got, err := DecodePayload[FibPush](env)
	if err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if got.Epoch != 7 || len(got.Entries) != 1 || !slices.Equal(got.Entries[0].PrimaryPath, []uint8{101, 1}) {
		t.Fatalf("unexpected decoded payload: %+v", got)
	}
}
