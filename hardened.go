package emtp

import "errors"

// NewHardened enforces minimum library integration conditions. This is NOT a
// production security certification, nor does it configure the external TLS
// listener, witness independence, account authorization or backend fencing.
// The caller must independently qualify those components. The laboratory CLI
// continues to use New, with explicitly selected test modes.
func NewHardened(cfg Config) (*Server, error) {
	if cfg.Credentials == nil || cfg.AuthorizeRequest == nil || cfg.AllowClassical || len(cfg.PSK) != 0 {
		return nil, errors.New("hardened integration requires peer credentials and explicit request authorization")
	}
	cfg.Credentials.mu.RLock()
	valid := cfg.Credentials.anchored && cfg.Credentials.log != nil && !cfg.Credentials.failed
	cfg.Credentials.mu.RUnlock()
	if !valid {
		return nil, errors.New("hardened integration requires an anchored durable credential registry")
	}
	if cfg.Operations != nil {
		cfg.Operations.mu.Lock()
		valid = cfg.Operations.anchored && cfg.Operations.log != nil && !cfg.Operations.failed
		cfg.Operations.mu.Unlock()
		if !valid {
			return nil, errors.New("hardened integration requires anchored operation ledger when enabled")
		}
	}
	cfg.RequirePQ = true
	return New(cfg)
}
