//go:build !linux

package sparsefile

// seekDataRefusedPath refuses SEEK_DATA and reads as empty: macOS refuses
// SEEK_DATA on a character device such as /dev/null.
const seekDataRefusedPath = "/dev/null"
