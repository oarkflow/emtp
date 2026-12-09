package emtp

import (
	"context"
	"errors"
)

// CredentialVersion exposes identity metadata, never the secret. Generation
// is a compare-and-swap precondition, not an authentication credential.
type CredentialVersion struct {
	ID, Principal string
	Generation    uint64
}

var ErrRecoveryDenied = errors.New("credential recovery denied or stale")

// RecoveryRequest must be authenticated by an independent account recovery
// mechanism (for example MFA with separately protected credentials). The
// current EMTP session or old PSK alone is NOT sufficient proof.
type RecoveryRequest struct {
	Expected  CredentialVersion
	Reference string // independently generated, non-secret approval reference
}
type AuthorizeRecovery func(context.Context, RecoveryRequest) bool

func (s *CredentialStore) CredentialVersion(id string) (CredentialVersion, bool) {
	c, ok := s.lookup(id)
	defer clear(c.key[:])
	if !ok {
		return CredentialVersion{}, false
	}
	return CredentialVersion{ID: id, Principal: c.principal, Generation: c.generation}, true
}

// Recover replaces an active credential atomically with a freshly generated
// secret, after independent application authorization. It is not exposed as
// an EMTP route. Deliver the returned key through a separately authenticated
// confidential mechanism and clear it after delivery. If delivery fails, do
// not restore the old key: perform another independently authorized recovery.
// A revoked identity is not resurrected by this method; re-enrollment is a
// separate administrative action. Already-admitted operations are not canceled.
func (s *CredentialStore) Recover(ctx context.Context, req RecoveryRequest, authorize AuthorizeRecovery) ([]byte, CredentialVersion, error) {
	if ctx == nil || ctx.Err() != nil || authorize == nil || !validCredentialID(req.Expected.ID) || req.Expected.Principal == "" || req.Expected.Generation == 0 || !validCredentialID(req.Reference) {
		return nil, CredentialVersion{}, ErrRecoveryDenied
	}
	observed, ok := s.CredentialVersion(req.Expected.ID)
	if !ok || observed != req.Expected || !authorize(ctx, req) || ctx.Err() != nil {
		return nil, CredentialVersion{}, ErrRecoveryDenied
	}
	key, err := random(32)
	if err != nil {
		return nil, CredentialVersion{}, err
	}
	success := false
	defer func() {
		if !success {
			clear(key)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.entries[req.Expected.ID]
	defer clear(c.key[:])
	if !ok || s.failed || c.principal != req.Expected.Principal || c.generation != req.Expected.Generation || ctx.Err() != nil {
		return nil, CredentialVersion{}, ErrRecoveryDenied
	}
	if s.log != nil && s.log.Check() != nil {
		return nil, CredentialVersion{}, ErrRecoveryDenied
	}
	if err = s.change(credentialEvent{Op: "put", ID: req.Expected.ID, Principal: c.principal, Key: key, RecoveryRef: req.Reference}, true); err != nil {
		return nil, CredentialVersion{}, err
	}
	success = true
	return key, CredentialVersion{ID: req.Expected.ID, Principal: c.principal, Generation: s.generation}, nil
}
