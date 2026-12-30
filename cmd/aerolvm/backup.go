package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// aerolvm backup: an online backup of one server (POST
// /v1/cluster/nodes/{id}/backup, pkg/backupwire), so a runbook needs no
// raw HTTP and no stop of the server.

// backupResult is what --json prints.
type backupResult struct {
	Output    string `json:"output"`
	Node      string `json:"node"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	RaftIndex string `json:"raft_index"`
	RaftTerm  string `json:"raft_term"`
	// Format is tar.gz, or tar.gz+age when the server encrypted it for
	// Recipients (its SB_BACKUP_RECIPIENTS).
	Format     string `json:"format"`
	Recipients string `json:"recipients,omitempty"`
}

func runBackup(ctx context.Context, a *app, args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "decrypt":
			return runBackupDecrypt(ctx, a, args[1:])
		case "verify":
			return runBackupVerify(ctx, a, args[1:])
		}
	}
	fs, c := a.newFlagSet("backup")
	var node, output string
	fs.StringVar(&node, "node", "", "")
	fs.StringVar(&output, "output", "", "")
	pos, _, err := parseArgs(fs, args)
	if err != nil {
		return a.flagError(c, "backup", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "backup", "unexpected argument %q", pos[0])
	}
	if node = strings.TrimSpace(node); node == "" {
		return a.usageError(c, "backup", "--node is required: the server to back up, as aerolvm get nodes shows it")
	}
	if output == "" {
		return a.usageError(c, "backup", "--output is required: the file to write")
	}
	// A backup never replaces another: an old one may be the only good
	// copy left.
	if _, err := os.Lstat(output); err == nil {
		return a.usageError(c, "backup", "%s exists already; name a new file", output)
	}
	conn, err := a.resolve(ctx, c)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	res, err := a.downloadBackup(ctx, c, conn, node, output)
	if err != nil {
		return a.fail(c, err, exitError)
	}
	if c.json {
		a.printJSON(res)
		return exitOK
	}
	fmt.Fprintf(a.stdout, "wrote %s: %d bytes, sha256 %s\n", res.Output, res.Bytes, res.SHA256)
	fmt.Fprintf(a.stdout, "node %s, Raft snapshot at index %s, term %s\n", res.Node, res.RaftIndex, res.RaftTerm)
	if res.Format == backupwire.FormatEncrypted {
		fmt.Fprintf(a.stdout, "The server encrypted it for %s. Any one of those keys opens it (aerolvm backup decrypt).\n", res.Recipients)
		return exitOK
	}
	fmt.Fprintln(a.stdout, "The file holds the server's keys. Keep it encrypted, where only the people who may restore the cell can read it.")
	return exitOK
}

// downloadBackup asks node for a backup and keeps it at output only when
// its bytes match the SHA-256 the server sent. Not retried: each call
// makes a new snapshot, and a 409 means one is running already.
func (a *app) downloadBackup(ctx context.Context, c *commonFlags, conn connection, node, output string) (backupResult, error) {
	res := backupResult{Output: output, Node: node}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(conn.apiURL, "/")+backupwire.Path(node), nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+conn.token)
	client := a.apiHTTPClient(c, conn)
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
		return res, refusalFrom(resp, raw)
	}
	want := resp.Header.Get(backupwire.HeaderSHA256)
	if !backupwire.ValidSHA256(want) {
		return res, fmt.Errorf("the server sent no SHA-256 for the backup (header %s is %q); nothing was kept", backupwire.HeaderSHA256, want)
	}
	if got := resp.Header.Get(backupwire.HeaderNode); got != node {
		return res, fmt.Errorf("asked node %s for a backup, and node %q answered; nothing was kept", node, got)
	}
	res.RaftIndex, res.RaftTerm = resp.Header.Get(backupwire.HeaderRaftIndex), resp.Header.Get(backupwire.HeaderRaftTerm)
	res.Format, res.Recipients = backupwire.FormatOf(resp.Header), resp.Header.Get(backupwire.HeaderRecipients)
	tmp, err := os.CreateTemp(filepath.Dir(output), ".aerolvm-backup-*")
	if err != nil {
		return res, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), resp.Body)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return res, fmt.Errorf("the backup stopped after %d bytes: %w; nothing was kept", n, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return res, fmt.Errorf("the backup's SHA-256 is %s, and the server sent %s; nothing was kept", got, want)
	}
	// A link, not a rename: it refuses a file that appeared at output
	// meanwhile instead of replacing it.
	if err := os.Link(tmp.Name(), output); err != nil {
		if errors.Is(err, os.ErrExist) {
			return res, fmt.Errorf("%s appeared while the backup ran; nothing was kept", output)
		}
		return res, err
	}
	res.Bytes, res.SHA256 = n, want
	return res, nil
}
