package main

import (
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sessions"
)

// terminalConn is what a terminal pump (pumpDaytonaPTY, pumpSession) uses of
// its *websocket.Conn, so a test can drive the pump with a fake.
type terminalConn interface {
	ReadMessage() (messageType int, p []byte, err error)
	WriteMessage(messageType int, data []byte) error
	WriteJSON(v any) error
	WriteControl(messageType int, data []byte, deadline time.Time) error
	Close() error
}

// terminalSession is what a terminal pump uses of its *sessions.Session.
type terminalSession interface {
	Subscribe() (<-chan sessions.Frame, func())
	Write(p []byte) (int, error)
	Resize(cols, rows int) error
	Signal(name string) error
	Done() <-chan struct{}
	ExitInfo() (int, string)
}

// terminalDrainWait bounds how long a pump waits for its reader: for the
// input a client sent just before it went, and for the reader to end once
// the connection is closed.
const terminalDrainWait = time.Second

// waitForTerminalInput runs when a frame write to the client fails. The
// client is most likely gone, but a line it sent just before it went can
// still sit unread in the socket: the reader may not have run since it
// arrived (issue #2255). Closing the connection now would throw that line
// away, so this waits for the reader to take it and end, which it does at
// once when the client is gone. A client still connected (a write that
// timed out) is cut off after terminalDrainWait.
func waitForTerminalInput(readerDone <-chan struct{}) {
	waitDone(readerDone, terminalDrainWait)
}

// endTerminalPump closes the connection, which ends the reader's read, and
// waits (bounded) for the reader to return, so a pump that ends leaves no
// reader behind. A reader stuck writing to a shell that reads no input is
// left after terminalDrainWait, as before.
func endTerminalPump(conn terminalConn, readerDone <-chan struct{}) {
	_ = conn.Close()
	waitDone(readerDone, terminalDrainWait)
}
