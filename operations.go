package emtp

import (
	"bytes"
	"crypto/sha256"
	"emtp/checkpoint"
	"emtp/internal/journal"
	"encoding/json"
	"errors"
	"sync"
)

// OperationLedger is a durable, fail-closed, principal-scoped idempotency
// journal. A pending operation is never dispatched again automatically, even
// after a crash. It does not provide atomicity with external side effects.
type OperationLedger struct {
	mu       sync.Mutex
	log      *journal.Journal
	entries  map[string]operation
	failed   bool
	anchored bool
	inflight map[string]bool
}
type operation struct {
	Digest [32]byte
	Done   bool
	Status int
	Body   []byte
}
type operationEvent struct {
	Key   string
	Value operation
}

func OpenOperationLedger(path string, key []byte, create bool) (*OperationLedger, error) {
	return OpenOperationLedgerAnchored(path, key, create, nil)
}
func OpenOperationLedgerAnchored(path string, key []byte, create bool, anchor *checkpoint.Config) (*OperationLedger, error) {
	l := &OperationLedger{entries: map[string]operation{}, inflight: map[string]bool{}}
	j, e := journal.OpenAnchored(path, key, "EMTP operation ledger v1", create, func(b []byte) error {
		var ev operationEvent
		if e := json.Unmarshal(b, &ev); e != nil {
			return e
		}
		return l.apply(ev, false)
	}, anchor)
	if e != nil {
		return nil, e
	}
	l.log = j
	l.anchored = anchor != nil
	return l, nil
}
func (l *OperationLedger) apply(ev operationEvent, write bool) error {
	old, ok := l.entries[ev.Key]
	if len(ev.Key) != 43 || (!ok && ev.Value.Done) || (ok && (old.Done || !ev.Value.Done || old.Digest != ev.Value.Digest)) || len(ev.Value.Body) > maxBody/2 || (!ok && len(l.entries) >= 100000) {
		return errors.New("invalid operation transition or capacity")
	}
	if ev.Value.Done && (ev.Value.Status < 100 || ev.Value.Status > 599) {
		return errors.New("invalid outcome")
	}
	if write {
		b, e := json.Marshal(ev)
		if e == nil {
			e = l.log.Append(b)
		}
		clear(b)
		if e != nil {
			l.failed = true
			return e
		}
	}
	l.entries[ev.Key] = ev.Value
	return nil
}
func opKey(principal, route, id string) string {
	return Encode(Hash(Frame(label("EMTP operation identity"), label(principal), label(route), label(id))))
}

// begin returns existing result, or marks an operation pending before dispatch.
func (l *OperationLedger) begin(key string, body []byte) (operation, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed || l.log.Check() != nil {
		return operation{}, false, errors.New("ledger unavailable")
	}
	d := sha256.Sum256(body)
	if v, ok := l.entries[key]; ok {
		if v.Digest != d {
			return operation{Status: 409, Body: []byte("operation ID conflict")}, false, nil
		}
		if !v.Done {
			return operation{Status: 409, Body: []byte("operation pending; reconcile before retry")}, false, nil
		}
		v.Body = bytes.Clone(v.Body)
		return v, false, nil
	}
	v := operation{Digest: d}
	if e := l.apply(operationEvent{key, v}, true); e != nil {
		return operation{}, false, e
	}
	l.inflight[key] = true
	return v, true, nil
}
func (l *OperationLedger) finish(key string, v operation, status int, body []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return errors.New("ledger unavailable")
	}
	delete(l.inflight, key)
	v.Done = true
	v.Status = status
	v.Body = bytes.Clone(body)
	return l.apply(operationEvent{key, v}, true)
}

// ResolvePending records an externally reconciled outcome. Call only from an
// authorized administrative workflow after verifying application side effects.
func (l *OperationLedger) ResolvePending(principal, route, id string, status int, body []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failed {
		return errors.New("ledger unavailable")
	}
	key := opKey(principal, route, id)
	v, ok := l.entries[key]
	if !ok || v.Done || l.inflight[key] {
		return errors.New("no pending operation")
	}
	v.Done = true
	v.Status = status
	v.Body = bytes.Clone(body)
	return l.apply(operationEvent{key, v}, true)
}
func (l *OperationLedger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.failed = true
	return l.log.Close()
}

func (l *OperationLedger) abandon(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.inflight, key)
}
