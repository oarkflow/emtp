// Package witness implements a single, independent, durable checkpoint authority.
// Its storage and TLS keys MUST be outside the protected host's rollback domain.
// It is not a consensus system and has no automatic expiry or takeover.
package witness

import (
	"context"
	"emtp/checkpoint"
	"emtp/internal/journal"
	"encoding/json"
	"errors"
	"sync"
)

type state struct {
	Head  checkpoint.Head
	Owner string
}
type Store struct {
	mu      sync.Mutex
	entries map[string]state
	log     *journal.Journal
	failed  bool
}

func Open(path string, key []byte, create bool) (*Store, error) {
	s := &Store{entries: map[string]state{}}
	j, e := journal.Open(path, key, "EMTP independent checkpoint authority v1", create, func(b []byte) error {
		var v checkpoint.Request
		if e := json.Unmarshal(b, &v); e != nil {
			return e
		}
		return s.apply(v, false)
	})
	if e != nil {
		return nil, e
	}
	s.log = j
	return s, nil
}
func (s *Store) Apply(ctx context.Context, v checkpoint.Request) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	return s.apply(v, true)
}
func (s *Store) apply(v checkpoint.Request, persist bool) error {
	if s.failed {
		return errors.New("witness unavailable")
	}
	if !checkpoint.ValidID(v.Stream) || !checkpoint.ValidOwner(v.Owner) {
		return checkpoint.ErrConflict
	}
	old, ok := s.entries[v.Stream]
	next := old
	switch v.Action {
	case "acquire":
		if v.Create {
			if ok || v.Previous.Sequence != 0 || v.Previous.Digest == ([32]byte{}) || len(s.entries) >= 10000 {
				return checkpoint.ErrConflict
			}
			next = state{v.Previous, v.Owner}
		} else {
			if !ok || old.Owner != "" || old.Head != v.Previous {
				return checkpoint.ErrConflict
			}
			next.Owner = v.Owner
		}
	case "check":
		if !ok || old.Owner != v.Owner || old.Head != v.Previous || v.Create {
			return checkpoint.ErrConflict
		}
		return nil
	case "advance":
		if !ok || old.Owner != v.Owner || old.Head != v.Previous || v.Create || old.Head.Sequence == ^uint64(0) || v.Next.Sequence != old.Head.Sequence+1 || v.Next.Digest == ([32]byte{}) || v.Next.Digest == old.Head.Digest {
			return checkpoint.ErrConflict
		}
		next.Head = v.Next
	case "release":
		if !ok || old.Owner != v.Owner || old.Head != v.Previous || v.Create {
			return checkpoint.ErrConflict
		}
		next.Owner = ""
	default:
		return checkpoint.ErrConflict
	}
	if persist {
		b, e := json.Marshal(v)
		if e == nil {
			e = s.log.Append(b)
		}
		if e != nil {
			s.failed = true
			return e
		}
	}
	s.entries[v.Stream] = next
	return nil
}

// Inspect is for offline operators; the network service never exposes owner IDs.
func (s *Store) Inspect(stream string) (checkpoint.Head, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.entries[stream]
	return v.Head, v.Owner, ok
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = true
	return s.log.Close()
}
