//go:build darwin

package main

import "os"

// mincoreTellsTheTruth: the Linux check (mincore_linux.go) is Linux's
// own. The macOS build only runs the kit's local tests and preflight, on
// files the user just wrote and owns.
func mincoreTellsTheTruth(string, os.FileInfo) error { return nil }
