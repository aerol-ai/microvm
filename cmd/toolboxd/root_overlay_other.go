//go:build !linux

package main

import (
	"errors"
	"os"
)

// The root overlay is a Firecracker guest's, which is Linux. Elsewhere the
// root is never an overlay and the move refuses.
type otherRootOverlayOps struct{}

func newRootOverlayOps() rootOverlayOps { return otherRootOverlayOps{} }

var errRootOverlayLinuxOnly = errors.New("root overlay: linux-only (build tag !linux)")

func (otherRootOverlayOps) rootIsOverlay() (bool, error)         { return false, nil }
func (otherRootOverlayOps) makeRootPrivate() error               { return errRootOverlayLinuxOnly }
func (otherRootOverlayOps) mkdirAll(string, os.FileMode) error   { return errRootOverlayLinuxOnly }
func (otherRootOverlayOps) mountDisk(string, string) error       { return errRootOverlayLinuxOnly }
func (otherRootOverlayOps) unmount(string) error                 { return errRootOverlayLinuxOnly }
func (otherRootOverlayOps) pivotInto(string) error               { return errRootOverlayLinuxOnly }
func (otherRootOverlayOps) mountOverlay(_, _, _, _ string) error { return errRootOverlayLinuxOnly }
