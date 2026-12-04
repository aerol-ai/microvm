package nsbuild

// Pin is what a namespace's path holds (PinAt).
type Pin int

const (
	// PinMissing: nothing is at the path.
	PinMissing Pin = iota
	// PinLive: a network namespace is bound at the path.
	PinLive
	// PinStale: a file is at the path, but no namespace is bound to it.
	// The bind went with the machine that made it, and the folder kept
	// the file: a Kubernetes emptyDir does across a restart, where a
	// tmpfs /run does not. A task told to join it fails in runc, and CNI
	// DEL fails on it before it frees the address lease.
	PinStale
)
