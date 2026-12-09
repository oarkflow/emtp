//go:build linux || darwin || freebsd

// Package journal implements a bounded, encrypted, single-owner append log.
// It detects corruption and incomplete writes; it cannot detect restoration of
// an older valid file without an independent monotonic checkpoint.
package journal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"emtp/checkpoint"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const MaxRecord = 2 << 20
const MaxFile = 128 << 20
const headerSize = 8 + 32 + 16 + 32

var magic = []byte("EMTPJ01\n")
var anchoredMagic = []byte("EMTPJ02\n")

type Journal struct {
	mu     sync.Mutex
	f      *os.File
	a      cipher.AEAD
	header []byte
	prev   [32]byte
	seq    uint64
	size   int64
	failed bool
	anchor *checkpoint.Config
	owner  string
}

func Open(path string, key []byte, domain string, create bool, replay func([]byte) error) (*Journal, error) {
	return OpenAnchored(path, key, domain, create, replay, nil)
}

func OpenAnchored(path string, key []byte, domain string, create bool, replay func([]byte) error, anchor *checkpoint.Config) (*Journal, error) {
	if anchor != nil && (anchor.Authority == nil || !checkpoint.ValidID(anchor.Stream)) {
		return nil, errors.New("invalid checkpoint configuration")
	}
	if len(key) != 32 || domain == "" || replay == nil {
		return nil, errors.New("journal requires key, domain and replay")
	}
	dir := filepath.Dir(path)
	st, e := os.Stat(dir)
	if e != nil {
		return nil, e
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("journal parent must be private (0700)")
	}
	flags := syscall.O_RDWR | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if create {
		flags |= syscall.O_CREAT | syscall.O_EXCL
	}
	fd, e := syscall.Open(path, flags, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, fmt.Errorf("journal already owned: %w", e)
	}
	fs, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !fs.Mode().IsRegular() || fs.Mode().Perm()&0077 != 0 || fs.Size() > MaxFile {
		return nil, errors.New("invalid journal file")
	}
	j := &Journal{f: f}
	expectedMagic := magic
	if anchor != nil {
		expectedMagic = anchoredMagic
		domain += "\x00checkpoint stream\x00" + anchor.Stream
	}
	dh := sha256.Sum256([]byte(domain))
	j.header = make([]byte, headerSize)
	if create {
		copy(j.header, expectedMagic)
		copy(j.header[8:], dh[:])
		if _, e = io.ReadFull(rand.Reader, j.header[40:56]); e != nil {
			return nil, e
		}
		m := hmac.New(sha256.New, journalKey(key, j.header[:56], "header"))
		m.Write(j.header[:56])
		copy(j.header[56:], m.Sum(nil))
		if e = writeAll(f, j.header); e != nil {
			return nil, e
		}
		if e = f.Sync(); e != nil {
			return nil, e
		}
		d, e := os.Open(dir)
		if e != nil {
			return nil, e
		}
		e = d.Sync()
		d.Close()
		if e != nil {
			return nil, e
		}
	} else {
		if _, e = io.ReadFull(f, j.header); e != nil {
			return nil, e
		}
		if !bytes.Equal(j.header[:8], expectedMagic) || !bytes.Equal(j.header[8:40], dh[:]) {
			return nil, errors.New("journal header mismatch")
		}
	}
	m := hmac.New(sha256.New, journalKey(key, j.header[:56], "header"))
	m.Write(j.header[:56])
	if !hmac.Equal(j.header[56:], m.Sum(nil)) {
		return nil, errors.New("journal key mismatch")
	}
	ek := journalKey(key, j.header[:56], "encryption")
	defer clear(ek)
	block, e := aes.NewCipher(ek)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	j.a = a
	j.size = headerSize
	for {
		var n [4]byte
		_, e = io.ReadFull(f, n[:])
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, errors.New("incomplete journal frame")
		}
		l := binary.BigEndian.Uint32(n[:])
		if l < uint32(a.NonceSize()+a.Overhead()) || l > MaxRecord+64 {
			return nil, errors.New("invalid journal frame length")
		}
		buf := make([]byte, l)
		if _, e = io.ReadFull(f, buf); e != nil {
			return nil, errors.New("incomplete journal record")
		}
		plain, e := a.Open(nil, buf[:a.NonceSize()], buf[a.NonceSize():], j.aad())
		if e != nil {
			return nil, errors.New("journal authentication failed")
		}
		e = replay(plain)
		clear(plain)
		if e != nil {
			return nil, fmt.Errorf("journal replay: %w", e)
		}
		j.prev = sha256.Sum256(buf)
		j.seq++
		j.size += int64(4 + l)
	}
	if anchor != nil {
		copyConfig := *anchor
		j.anchor = &copyConfig
		j.owner, e = checkpoint.NewOwner()
		if e != nil {
			return nil, e
		}
		if e = j.remote("acquire", j.head(), checkpoint.Head{}, create); e != nil {
			return nil, fmt.Errorf("checkpoint acquisition: %w", e)
		}
	}
	ok = true
	return j, nil
}

// head binds the file identity and its complete authenticated chain tip.
func (j *Journal) head() checkpoint.Head {
	h := sha256.New()
	h.Write([]byte("EMTP checkpoint head v1"))
	h.Write(j.header)
	h.Write(binary.BigEndian.AppendUint64(nil, j.seq))
	h.Write(j.prev[:])
	var d [32]byte
	copy(d[:], h.Sum(nil))
	return checkpoint.Head{Sequence: j.seq, Digest: d}
}
func (j *Journal) remote(action string, previous, next checkpoint.Head, create bool) error {
	if j.anchor == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return j.anchor.Authority.Apply(ctx, checkpoint.Request{Action: action, Stream: j.anchor.Stream, Owner: j.owner, Previous: previous, Next: next, Create: create})
}

// Check verifies ownership and exact head against the remote authority. Any
// ambiguity permanently poisons this open journal until operator recovery.
func (j *Journal) Check() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed || j.f == nil {
		return errors.New("journal unavailable")
	}
	if e := j.remote("check", j.head(), checkpoint.Head{}, false); e != nil {
		j.failed = true
		return e
	}
	return nil
}
func (j *Journal) aad() []byte {
	out := append([]byte{}, j.header...)
	out = binary.BigEndian.AppendUint64(out, j.seq)
	return append(out, j.prev[:]...)
}
func writeAll(w io.Writer, b []byte) error {
	n, e := w.Write(b)
	if e != nil {
		return e
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
func (j *Journal) Append(data []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed || j.f == nil {
		return errors.New("journal unavailable")
	}
	if len(data) > MaxRecord || j.size+int64(len(data)+64) > MaxFile {
		return errors.New("journal capacity exhausted")
	}
	previous := j.head()
	if e := j.remote("check", previous, checkpoint.Head{}, false); e != nil {
		j.failed = true
		return e
	}
	nonce := make([]byte, j.a.NonceSize())
	if _, e := io.ReadFull(rand.Reader, nonce); e != nil {
		return e
	}
	buf := j.a.Seal(nonce, nonce, data, j.aad())
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(buf)))
	frame = append(frame, buf...)
	if e := writeAll(j.f, frame); e != nil {
		j.failed = true
		return e
	}
	if e := j.f.Sync(); e != nil {
		j.failed = true
		return e
	}
	j.prev = sha256.Sum256(buf)
	j.seq++
	j.size += int64(len(frame))
	if e := j.remote("advance", previous, j.head(), false); e != nil {
		j.failed = true
		return fmt.Errorf("checkpoint advance uncertain: %w", e)
	}
	return nil
}
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.f == nil {
		return nil
	}
	var e error
	if !j.failed {
		e = j.remote("release", j.head(), checkpoint.Head{}, false)
	}
	e2 := j.f.Close()
	j.f = nil
	if e != nil {
		return e
	}
	return e2
}

func journalKey(master, header []byte, purpose string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("EMTP journal v1 " + purpose))
	m.Write(header)
	return m.Sum(nil)
}
