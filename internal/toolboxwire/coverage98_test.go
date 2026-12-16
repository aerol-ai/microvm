package toolboxwire

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func dialLogs(t *testing.T, srv *httptest.Server) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// A write deadline already in the past fails the replay before any frame
// is sent, and fails a live frame when there is no replay to send first.
func TestFollowLogsWriteErrors(t *testing.T) {
	upgrader := NewLogsUpgrader()
	replayDone := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetWriteDeadline(time.Now().Add(-time.Second))
		replayDone <- FollowLogs(conn, []byte("replay"), make(chan []byte))
	}))
	defer srv.Close()
	dialLogs(t, srv)
	if <-replayDone {
		t.Fatal("a failed replay write is not an ended command")
	}

	frameDone := make(chan bool, 1)
	frames := make(chan []byte, 1)
	frames <- []byte("live")
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetWriteDeadline(time.Now().Add(-time.Second))
		frameDone <- FollowLogs(conn, nil, frames)
	}))
	defer srv2.Close()
	dialLogs(t, srv2)
	select {
	case ended := <-frameDone:
		if ended {
			t.Fatal("a failed frame write is not an ended command")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not return")
	}
}

// WriteControl on a closed socket is the ping loop's exit. The interval
// is short so the test does not wait out the production 30s.
func TestArmLivenessPingWriteError(t *testing.T) {
	upgrader := NewLogsUpgrader()
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_, stop := ArmLiveness(conn, Liveness{
			PingInterval:  15 * time.Millisecond,
			PongWait:      time.Second,
			PingWriteWait: 50 * time.Millisecond,
		})
		defer stop()
		_ = conn.Close()
		close(started)
		time.Sleep(80 * time.Millisecond)
	}))
	defer srv.Close()
	dialLogs(t, srv)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not arm liveness")
	}
	time.Sleep(100 * time.Millisecond)
}
