package gatewaysigner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// SecretDataKey is the Secret's one data key.
const SecretDataKey = "state"

// The store's answers a caller acts on. Any other error (the API server
// unreachable, a 5xx) is passed on as it is: try again later.
var (
	// ErrNoSecret: the Secret does not exist. The chart makes it, so the
	// install is wrong; a gateway never makes one (it has no right to).
	ErrNoSecret = errors.New("gateway signer: the signer Secret does not exist")
	// ErrDenied: the gateway may not read or update the Secret.
	ErrDenied = errors.New("gateway signer: not allowed to use the signer Secret")
	// ErrConflict: another gateway wrote the Secret since this one read
	// it. Read again and use what is there.
	ErrConflict = errors.New("gateway signer: the signer Secret changed since it was read")
	// ErrGeneration: a write whose generation is not above the stored one.
	ErrGeneration = errors.New("gateway signer: a write must raise the generation")
	// ErrNotLoaded: Save was given no read to write over.
	ErrNotLoaded = errors.New("gateway signer: save needs the state as it was loaded")
)

// SecretAPI is the two Secret calls the store makes (kubeapi.KubeClient).
type SecretAPI interface {
	GetSecret(ctx context.Context, namespace, name string) (*kubeapi.Secret, error)
	UpdateSecret(ctx context.Context, namespace, name string, s *kubeapi.Secret) (*kubeapi.Secret, error)
}

// Store reads and writes the state in one Secret.
type Store struct {
	api       SecretAPI
	namespace string
	name      string
	ring      *secrets.Cipher
}

// NewStore is a store for the Secret namespace/name, sealed by ring (the
// data ring).
func NewStore(api SecretAPI, namespace, name string, ring *secrets.Cipher) (*Store, error) {
	if api == nil || ring == nil || namespace == "" || name == "" {
		return nil, errors.New("gateway signer: a store needs the Secret API, its namespace and name, and the data ring")
	}
	return &Store{api: api, namespace: namespace, name: name, ring: ring}, nil
}

// Loaded is one read of the Secret.
type Loaded struct {
	// Empty: the Secret holds no state yet, as the chart makes it. Only
	// then may a gateway make the first state.
	Empty bool
	// State is the stored state when not Empty.
	State State
	// RingKeyID is the ring key that sealed State. When it is not the
	// ring's current key, a write seals it again.
	RingKeyID uint32
	secret    *kubeapi.Secret
}

// LogValue is the read without the state's seeds.
func (l Loaded) LogValue() slog.Value {
	return slog.GroupValue(slog.Bool("empty", l.Empty), slog.Any("state", l.State), slog.Any("ring_key_id", l.RingKeyID))
}

// Load reads the state. It never reads a state it cannot open as Empty
// (ErrUnreadable): only a Secret with no state is.
func (s *Store) Load(ctx context.Context) (Loaded, error) {
	sec, err := s.api.GetSecret(ctx, s.namespace, s.name)
	if err != nil {
		return Loaded{}, classify(err)
	}
	sealed, _, err := sec.Data(SecretDataKey)
	if err != nil {
		return Loaded{}, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	if len(sealed) == 0 {
		return Loaded{Empty: true, secret: sec}, nil
	}
	st, keyID, err := Open(s.ring, s.where(), sealed)
	if err != nil {
		return Loaded{}, err
	}
	return Loaded{State: st, RingKeyID: keyID, secret: sec}, nil
}

// Save writes next over prev, the read it follows, on the condition that
// no one wrote the Secret since (ErrConflict otherwise). next must raise
// the generation, and prev must not be a newer build's state. It returns
// the state as written.
func (s *Store) Save(ctx context.Context, prev Loaded, next State) (Loaded, error) {
	if prev.secret == nil {
		return Loaded{}, ErrNotLoaded
	}
	if !prev.Empty {
		if prev.State.Version > StateVersion {
			return Loaded{}, ErrNewerState
		}
		if next.Generation <= prev.State.Generation {
			return Loaded{}, fmt.Errorf("%w: %d after %d", ErrGeneration, next.Generation, prev.State.Generation)
		}
	}
	sealed, keyID, err := Seal(s.ring, s.where(), next)
	if err != nil {
		return Loaded{}, err
	}
	// This changes prev's object too. After any failed write, Load again:
	// a network error leaves open whether the write landed, and a second
	// Save from the same read is refused (ErrConflict) if it did.
	prev.secret.SetData(SecretDataKey, sealed)
	written, err := s.api.UpdateSecret(ctx, s.namespace, s.name, prev.secret)
	if err != nil {
		return Loaded{}, classify(err)
	}
	return Loaded{State: next, RingKeyID: keyID, secret: written}, nil
}

// where is the Secret, as the sealed state's AAD names it.
func (s *Store) where() string { return s.namespace + "/" + s.name }

func classify(err error) error {
	switch kubeapi.APIErrorCode(err) {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrNoSecret, err)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: %w", ErrDenied, err)
	case http.StatusConflict:
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}
