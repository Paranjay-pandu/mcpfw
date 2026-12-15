// Package rpc reads and writes newline-delimited JSON-RPC 2.0 messages, the
// framing MCP uses over stdio.
//
// Messages are decoded into plain maps rather than structs on purpose. Go's
// struct decoding matches keys case-insensitively and keeps the last duplicate,
// while the server on the other side may parse JSON differently. Decoding into
// a map keeps keys exact, and every message is re-encoded from that map before
// it is forwarded, so the server receives exactly the message that was checked.
package rpc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// MaxLine is the largest message accepted, in bytes.
const MaxLine = 64 << 20

// ErrTooLong is returned for a line longer than MaxLine.
var ErrTooLong = errors.New("message longer than the 64 MiB limit")

// Msg is one decoded JSON-RPC message.
type Msg map[string]any

// Parse decodes one line. It rejects anything that is not a single JSON object.
func Parse(line []byte) (Msg, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil, errors.New("empty line")
	}
	if line[0] == '[' {
		return nil, ErrBatch
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON object")
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	return Msg(m), nil
}

// ErrBatch is returned for a JSON-RPC batch, which MCP no longer allows.
var ErrBatch = errors.New("JSON-RPC batches are not supported")

// Method returns the method name, or "" for a response.
func (m Msg) Method() string {
	s, _ := m["method"].(string)
	return s
}

// HasID reports whether the message carries an id.
func (m Msg) HasID() bool {
	_, ok := m["id"]
	return ok
}

// ID returns the raw id value.
func (m Msg) ID() any { return m["id"] }

// IDKey returns the id in a form usable as a map key.
func (m Msg) IDKey() string { return IDKey(m["id"]) }

// IDKey encodes an id value as a map key.
func IDKey(id any) string {
	b, _ := json.Marshal(id)
	return string(b)
}

// IsRequest reports a request (method and id).
func (m Msg) IsRequest() bool { return m.Method() != "" && m.HasID() }

// IsNotification reports a notification (method, no id).
func (m Msg) IsNotification() bool { return m.Method() != "" && !m.HasID() }

// IsResponse reports a response (id, no method).
func (m Msg) IsResponse() bool {
	if m.Method() != "" || !m.HasID() {
		return false
	}
	_, hasResult := m["result"]
	_, hasError := m["error"]
	return hasResult || hasError
}

// Params returns the params object, or nil.
func (m Msg) Params() map[string]any {
	p, _ := m["params"].(map[string]any)
	return p
}

// Result returns the result object, or nil.
func (m Msg) Result() map[string]any {
	r, _ := m["result"].(map[string]any)
	return r
}

// InternalID reports whether an id was made by this program (see NewInternalID).
func InternalID(id any) bool {
	s, ok := id.(string)
	return ok && strings.HasPrefix(s, internalPrefix)
}

const internalPrefix = "mcpfw-"

// NewInternalID returns an id for a request that this program sends itself.
func NewInternalID(n uint64) string { return fmt.Sprintf("%s%d", internalPrefix, n) }

// Request builds a request.
func Request(id any, method string, params map[string]any) Msg {
	m := Msg{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	return m
}

// Notification builds a notification.
func Notification(method string, params map[string]any) Msg {
	m := Msg{"jsonrpc": "2.0", "method": method}
	if params != nil {
		m["params"] = params
	}
	return m
}

// Result builds a successful response.
func Result(id any, result map[string]any) Msg {
	return Msg{"jsonrpc": "2.0", "id": id, "result": result}
}

// Error builds an error response.
func Error(id any, code int, message string) Msg {
	return Msg{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}}
}

// Encode returns the message as one line, newline included.
func Encode(m any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil // Encoder adds the trailing newline
}

// Writer serialises writes from several goroutines onto one stream.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter wraps w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write encodes and writes one message.
func (w *Writer) Write(m any) error {
	b, err := Encode(m)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.w.Write(b)
	return err
}

// Reader reads one line at a time, refusing lines over MaxLine.
type Reader struct {
	br *bufio.Reader
}

// NewReader wraps r.
func NewReader(r io.Reader) *Reader { return &Reader{br: bufio.NewReaderSize(r, 64<<10)} }

// ReadLine returns the next line without its newline. At the end of a final
// line with no newline it returns that line and nil; after that, io.EOF.
func (r *Reader) ReadLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.br.ReadSlice('\n')
		if len(buf)+len(chunk) > MaxLine {
			// Drain the rest of the oversized line so the stream can recover.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.br.ReadSlice('\n')
			}
			return nil, ErrTooLong
		}
		buf = append(buf, chunk...)
		switch {
		case err == nil:
			return bytes.TrimRight(buf, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return bytes.TrimRight(buf, "\r\n"), nil
		default:
			return nil, err
		}
	}
}
