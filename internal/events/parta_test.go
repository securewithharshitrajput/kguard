package events

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestResolveOpUnlinkAndSocket(t *testing.T) {
	unlinkCases := []struct {
		subKind uint8
		want    string
	}{
		{0, ""},
		{1, "unlinkat"},
		{2, "unlink"},
		{3, "rmdir"},
		{99, ""},
	}
	for _, tc := range unlinkCases {
		if got := resolveOp(KindUnlink, tc.subKind, 0); got != tc.want {
			t.Fatalf("resolveOp(KindUnlink, %d, 0) = %q, want %q", tc.subKind, got, tc.want)
		}
	}

	if got := resolveOp(KindSocket, 38, 5); got != "af_alg" {
		t.Fatalf("resolveOp(KindSocket, 38, 5) = %q, want %q", got, "af_alg")
	}
	if got := resolveOp(KindSocket, 2, 0); got != "family_2" {
		t.Fatalf("resolveOp(KindSocket, 2, 0) = %q, want %q", got, "family_2")
	}
}

func TestKindSocketStringParseAndJSON(t *testing.T) {
	if got := KindSocket.String(); got != "socket" {
		t.Fatalf("KindSocket.String() = %q, want %q", got, "socket")
	}
	k, ok := ParseKind("socket")
	if !ok || k != KindSocket {
		t.Fatalf("ParseKind(\"socket\") = (%v, %v), want (%v, true)", k, ok, KindSocket)
	}

	ev := Event{
		Kind:    KindSocket,
		SubKind: 38,
		Op:      "af_alg",
		Pid:     42,
		Flags:   5,
		Comm:    "exploit",
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"Kind":"socket"`)) {
		t.Fatalf("expected \"Kind\":\"socket\" in JSON, got %s", b)
	}
	var out Event
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != KindSocket || out.Op != "af_alg" || out.SubKind != 38 {
		t.Fatalf("JSON round-trip mismatch: %+v", out)
	}
}
