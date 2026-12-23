package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestLinkStreamClosedBeforeStatusNeverReached is the regression test for
// BYOC M1 review r2 (core P3 2): a node past its refusal bound closes a
// busy stream with no reason. The call runs TLS inside the stream, so its
// handshake reads the status line before any request byte goes, and the
// close must count as never reached: the caller tries the next node.
func TestLinkStreamClosedBeforeStatusNeverReached(t *testing.T) {
	near, far := net.Pipe()
	got := make(chan []byte, 1)
	go func() {
		// The far end takes what arrives before it would answer, then
		// closes with no status line.
		buf := make([]byte, 4096)
		_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := far.Read(buf)
		_ = far.Close()
		got <- buf[:n]
	}()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &linkStreamConn{Conn: near}, nil
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test: the far end never answers
	}}
	req, _ := http.NewRequest(http.MethodPost, linkInternalURL("orch-2")+"/internal/x", bytes.NewReader([]byte("a write")))
	_, err := client.Do(req)
	if err == nil {
		t.Fatal("a stream closed before its status line answered the call")
	}
	if !neverReachedPeer(err) {
		t.Fatalf("a stream closed before its status line is not never-reached: %v", err)
	}
	sent := <-got
	if len(sent) == 0 || sent[0] != 0x16 || bytes.Contains(sent, []byte("a write")) || bytes.Contains(sent, []byte("POST")) {
		t.Fatalf("bytes before the status line = %q, want a TLS ClientHello alone", sent)
	}
}

// TestLinkStatusError: the error keeps its cause and its text.
func TestLinkStatusError(t *testing.T) {
	err := error(&linkStatusError{err: io.EOF})
	if !errors.Is(err, io.EOF) || err.Error() != "cluster link: read stream status: EOF" {
		t.Fatalf("err = %v", err)
	}
	if neverReachedPeer(errors.New("cluster link: read stream status: EOF")) {
		t.Fatal("a bare error with the same text counts as never reached")
	}
}
