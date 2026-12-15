package rpc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParseRejectsBatchAndJunk(t *testing.T) {
	if _, err := Parse([]byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)); !errors.Is(err, ErrBatch) {
		t.Fatalf("batch: got %v", err)
	}
	for _, s := range []string{`{"a":1} {"b":2}`, `"str"`, `null`, `{bad`, ``} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
}

func TestParseKeepsExactKeysAndLastDuplicate(t *testing.T) {
	m, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b","name":"c"}}`))
	if err != nil {
		t.Fatal(err)
	}
	p := m.Params()
	if p["name"] != "c" || p["Name"] != "b" {
		t.Fatalf("params = %v", p)
	}
	b, _ := Encode(m)
	if strings.Count(string(b), `"name":`) != 1 {
		t.Fatalf("re-encoded message keeps a duplicate: %s", b)
	}
}

func TestKinds(t *testing.T) {
	req, _ := Parse([]byte(`{"jsonrpc":"2.0","id":"x","method":"m"}`))
	note, _ := Parse([]byte(`{"jsonrpc":"2.0","method":"m"}`))
	resp, _ := Parse([]byte(`{"jsonrpc":"2.0","id":3,"result":{}}`))
	odd, _ := Parse([]byte(`{"jsonrpc":"2.0","id":3}`))
	if !req.IsRequest() || !note.IsNotification() || !resp.IsResponse() || odd.IsResponse() || odd.IsRequest() {
		t.Fatal("message kinds wrong")
	}
	if !InternalID(NewInternalID(7)) || InternalID("7") || InternalID(7) {
		t.Fatal("internal ids wrong")
	}
}

func TestBigNumbersSurvive(t *testing.T) {
	m, _ := Parse([]byte(`{"jsonrpc":"2.0","id":12345678901234567890,"result":{"n":1.000000000000000000001}}`))
	b, _ := Encode(m)
	if !bytes.Contains(b, []byte("12345678901234567890")) || !bytes.Contains(b, []byte("1.000000000000000000001")) {
		t.Fatalf("numbers changed: %s", b)
	}
}

func TestReadLine(t *testing.T) {
	long := strings.Repeat("x", 200<<10)
	r := NewReader(strings.NewReader("a\r\n" + long + "\nlast"))
	for _, want := range []string{"a", long, "last"} {
		got, err := r.ReadLine()
		if err != nil || string(got) != want {
			t.Fatalf("got %d bytes, %v", len(got), err)
		}
	}
	if _, err := r.ReadLine(); err == nil {
		t.Fatal("expected EOF")
	}
}
