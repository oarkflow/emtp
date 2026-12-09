package emtp

import (
	"crypto/sha256"
	"emtp/checkpoint"
	"emtp/internal/journal"
	"encoding/json"
	"errors"
	"sync"
)

// CredentialStore supports in-memory or encrypted durable, exclusive ownership.
// A retired key digest is never removed. Failed durable mutations fail closed.
// Rotation/revocation does not cancel operations already admitted.
type CredentialStore struct {
	mu             sync.RWMutex
	entries        map[string]credential
	generation     uint64
	keyOwners      map[[32]byte]string
	identityOwners map[string]string
	log            *journal.Journal
	failed         bool
	anchored       bool
}
type credential struct {
	principal  string
	key        [32]byte
	generation uint64
}
type credentialEvent struct {
	Op          string
	ID          string
	Principal   string
	Key         []byte
	RecoveryRef string `json:"recovery_ref,omitempty"`
}

func NewCredentialStore() *CredentialStore {
	return &CredentialStore{entries: map[string]credential{}, keyOwners: map[[32]byte]string{}, identityOwners: map[string]string{}}
}

// OpenCredentialStore explicitly creates or opens a private journal. Never
// restore old snapshots without invalidating all credentials out of band.
func OpenCredentialStore(path string, key []byte, create bool) (*CredentialStore, error) {
	return OpenCredentialStoreAnchored(path, key, create, nil)
}
func OpenCredentialStoreAnchored(path string, key []byte, create bool, anchor *checkpoint.Config) (*CredentialStore, error) {
	s := NewCredentialStore()
	j, e := journal.OpenAnchored(path, key, "EMTP credential registry v1", create, func(b []byte) error {
		var v credentialEvent
		if e := json.Unmarshal(b, &v); e != nil {
			return e
		}
		defer clear(v.Key)
		return s.change(v, false)
	}, anchor)
	if e != nil {
		return nil, e
	}
	s.log = j
	s.anchored = anchor != nil
	return s, nil
}
func validCredentialID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func (s *CredentialStore) change(v credentialEvent, persist bool) error {
	if s.failed {
		return errors.New("credential registry unavailable")
	}
	if !validCredentialID(v.ID) || (v.RecoveryRef != "" && (v.Op != "put" || !validCredentialID(v.RecoveryRef))) {
		return errors.New("invalid credential ID")
	}
	if s.entries == nil {
		s.entries = map[string]credential{}
		s.keyOwners = map[[32]byte]string{}
		s.identityOwners = map[string]string{}
	}
	var digest [32]byte
	switch v.Op {
	case "put":
		if len(v.Principal) == 0 || len(v.Principal) > 256 || len(v.Key) != 32 {
			return errors.New("invalid credential")
		}
		if _, ok := s.entries[v.ID]; !ok && len(s.entries) >= 100000 {
			return errors.New("credential limit")
		}
		if owner, ok := s.identityOwners[v.ID]; ok && owner != v.Principal {
			return errors.New("credential ID cannot change principal")
		}
		digest = sha256.Sum256(v.Key)
		if _, ok := s.keyOwners[digest]; ok {
			return errors.New("credential secret reuse (including retired keys)")
		}
		if len(s.keyOwners) >= 200000 || s.generation == ^uint64(0) {
			return errors.New("credential history exhausted")
		}
	case "revoke":
		if _, ok := s.entries[v.ID]; !ok {
			return errors.New("credential not found")
		}
	default:
		return errors.New("invalid credential operation")
	}
	if persist && s.log != nil {
		b, e := json.Marshal(v)
		if e == nil {
			e = s.log.Append(b)
		}
		clear(b)
		if e != nil {
			s.failed = true
			return e
		}
	}
	if v.Op == "put" {
		s.generation++
		c := credential{principal: v.Principal, generation: s.generation}
		copy(c.key[:], v.Key)
		s.entries[v.ID] = c
		s.keyOwners[digest] = v.ID
		s.identityOwners[v.ID] = v.Principal
	} else {
		delete(s.entries, v.ID)
	}
	return nil
}
func (s *CredentialStore) Put(id, principal string, key []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(credentialEvent{Op: "put", ID: id, Principal: principal, Key: key}, true)
}
func (s *CredentialStore) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(credentialEvent{Op: "revoke", ID: id}, true)
}
func (s *CredentialStore) lookup(id string) (credential, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.entries[id]
	if !ok || s.failed {
		return credential{}, false
	}
	if s.log != nil && s.log.Check() != nil {
		return credential{}, false
	}
	return v, true
}
func (s *CredentialStore) localActive(id string, generation uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.entries[id]
	return ok && !s.failed && v.generation == generation
}
func (s *CredentialStore) active(id string, generation uint64) bool {
	v, ok := s.lookup(id)
	return ok && v.generation == generation
}
func (s *CredentialStore) containsKey(key []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.keyOwners[sha256.Sum256(key)]
	return ok
}
func (s *CredentialStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = true
	clear(s.entries)
	if s.log != nil {
		return s.log.Close()
	}
	return nil
}
