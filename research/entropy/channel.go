//go:build linux || darwin || freebsd

// Package entropy is an experimental strictly provisioned, one-way record
// channel. It is NOT enabled in EMTP/1 HTTP or a production cipher suite.
// Its confidentiality is information-theoretic only when pad bytes are truly
// uniform, independent, secret at both endpoints, and never reused. The durable
// ledger has computational integrity; restoring old storage can defeat safety.
package entropy

import (
	"crypto/subtle"
	"emtp/checkpoint"
	"emtp/internal/journal"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
)

const MaxPayload = 4096
const tagSize = 16
const headerSize = 24 // channel identity + sequence
const maxPadSize = 1 << 30

type Role string

const Sender Role = "send"
const Receiver Role = "receive"

type Channel struct {
	mu            sync.Mutex
	pad           *os.File
	log           *journal.Journal
	id            [16]byte
	role          Role
	payload, slot int
	next, count   uint64
	failed        bool
}

// MaterialPerSlot includes OTP over fixed-size padded message, an independent
// random Toeplitz seed (one bit per diagonal), and an independent 128-bit mask.
func MaterialPerSlot(payload int) int {
	if payload < 1 || payload > MaxPayload {
		return 0
	}
	ct := payload + 4
	return ct + ((headerSize+ct)*8+127+7)/8 + tagSize
}

// Open uses a fixed sidecar journal path padPath+.spent. Creation must occur
// only once for a newly provisioned pad; never recreate missing ledgers.
func Open(padPath string, key []byte, id [16]byte, role Role, payload int, create bool) (*Channel, error) {
	return OpenAnchored(padPath, key, id, role, payload, create, nil)
}
func OpenAnchored(padPath string, key []byte, id [16]byte, role Role, payload int, create bool, anchor *checkpoint.Config) (*Channel, error) {
	slot := MaterialPerSlot(payload)
	if slot == 0 || (role != Sender && role != Receiver) {
		return nil, errors.New("invalid entropy channel configuration")
	}
	fd, e := syscall.Open(padPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), padPath)
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() <= 0 || st.Size() > maxPadSize || st.Size()%int64(slot) != 0 {
		return nil, errors.New("invalid pad file or size")
	}
	c := &Channel{pad: f, id: id, role: role, payload: payload, slot: slot, count: uint64(st.Size() / int64(slot))}
	domain := fmt.Sprintf("EMTP entropy channel v1 %x %s %d %d", id, role, payload, c.count)
	j, e := journal.OpenAnchored(padPath+".spent", key, domain, create, func(b []byte) error {
		if len(b) != 8 {
			return errors.New("invalid cursor")
		}
		n := binary.BigEndian.Uint64(b)
		if n <= c.next || n > c.count {
			return errors.New("invalid cursor advance")
		}
		c.next = n
		return nil
	}, anchor)
	if e != nil {
		return nil, e
	}
	c.log = j
	ok = true
	return c, nil
}
func (c *Channel) Remaining() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return 0
	}
	return c.count - c.next
}
func (c *Channel) Next() uint64 { c.mu.Lock(); defer c.mu.Unlock(); return c.next }
func (c *Channel) advance(next uint64) error {
	if c.failed || next <= c.next || next > c.count {
		return errors.New("entropy unavailable or invalid cursor")
	}
	if e := c.log.Append(binary.BigEndian.AppendUint64(nil, next)); e != nil {
		c.failed = true
		return e
	}
	c.next = next
	return nil
}

// SkipTo irreversibly retires slots for locally authorized recovery. Never
// accept a skip command from an unauthenticated network peer.
func (c *Channel) SkipTo(next uint64) error { c.mu.Lock(); defer c.mu.Unlock(); return c.advance(next) }
func (c *Channel) take() ([]byte, error) {
	if c.failed || c.next >= c.count {
		return nil, errors.New("entropy unavailable")
	}
	m := make([]byte, c.slot)
	if _, e := c.pad.ReadAt(m, int64(c.next)*int64(c.slot)); e != nil {
		clear(m)
		c.failed = true
		return nil, e
	}
	if e := c.advance(c.next + 1); e != nil {
		clear(m)
		return nil, e
	}
	return m, nil
}

// toeplitz computes a universal binary Toeplitz hash with 128-bit output.
// Matrix element (row,col)=seed[row+col], a Hankel orientation equivalent to
// reversing columns of a Toeplitz matrix. For any nonzero message difference,
// the 128 equations have full rank (pivot at its highest nonzero column).
// Tag mask ensures uniform tags independent of the seed and message.
func toeplitz(seed, mask, msg []byte) []byte {
	out := append([]byte{}, mask...)
	for col := 0; col < len(msg)*8; col++ {
		v := (msg[col/8] >> uint(col%8)) & 1
		for row := 0; row < 128; row++ {
			i := row + col
			bit := (seed[i/8] >> uint(i%8)) & v
			out[row/8] ^= bit << uint(row%8)
		}
	}
	return out
}

// Seal consumes material durably before any ciphertext is returned. One fixed
// size hides plaintext length, but timing and record count remain visible.
func (c *Channel) Seal(plain []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != Sender || len(plain) > c.payload {
		return nil, errors.New("wrong role or message too large")
	}
	seq := c.next
	material, e := c.take()
	if e != nil {
		return nil, e
	}
	defer clear(material)
	ctLen := c.payload + 4
	pkt := make([]byte, headerSize+ctLen)
	copy(pkt, c.id[:])
	binary.BigEndian.PutUint64(pkt[16:24], seq)
	ct := pkt[headerSize:]
	binary.BigEndian.PutUint32(ct, uint32(len(plain)))
	copy(ct[4:], plain)
	for i := range ct {
		ct[i] ^= material[i]
	}
	tag := toeplitz(material[ctLen:len(material)-tagSize], material[len(material)-tagSize:], pkt)
	return append(pkt, tag...), nil
}

// OpenRecord consumes a current, correctly sized slot BEFORE authentication:
// at most one forgery attempt is allowed per slot, at the cost of DoS risk.
// Wrong sequence/channel/length is rejected without consuming a slot.
func (c *Channel) OpenRecord(pkt []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctLen := c.payload + 4
	if c.role != Receiver || len(pkt) != headerSize+ctLen+tagSize || subtle.ConstantTimeCompare(pkt[:16], c.id[:]) != 1 || binary.BigEndian.Uint64(pkt[16:24]) != c.next {
		return nil, errors.New("invalid entropy record")
	}
	material, e := c.take()
	if e != nil {
		return nil, e
	}
	defer clear(material)
	tag := toeplitz(material[ctLen:len(material)-tagSize], material[len(material)-tagSize:], pkt[:len(pkt)-tagSize])
	if subtle.ConstantTimeCompare(tag, pkt[len(pkt)-tagSize:]) != 1 {
		return nil, errors.New("invalid entropy authentication; slot retired")
	}
	plain := make([]byte, ctLen)
	defer clear(plain)
	for i := range plain {
		plain[i] = pkt[headerSize+i] ^ material[i]
	}
	n := binary.BigEndian.Uint32(plain)
	if n > uint32(c.payload) {
		return nil, errors.New("invalid authenticated length")
	}
	return append([]byte{}, plain[4:4+n]...), nil
}
func (c *Channel) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed && c.pad == nil {
		return nil
	}
	c.failed = true
	e := c.log.Close()
	if c.pad != nil {
		e2 := c.pad.Close()
		c.pad = nil
		if e == nil {
			e = e2
		}
	}
	return e
}
