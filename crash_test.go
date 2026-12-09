//go:build linux || darwin || freebsd

package emtp

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Child exits via SIGKILL only after durable pending marker was acknowledged.
func TestCrashHelper(t *testing.T) {
	path := os.Getenv("EMTP_CRASH_JOURNAL")
	if path == "" {
		return
	}
	l, e := OpenOperationLedger(path, bytes.Repeat([]byte{7}, 32), false)
	if e != nil {
		t.Fatal(e)
	}
	id := Encode(bytes.Repeat([]byte{1}, 16))
	if _, run, e := l.begin(opKey("alice", "write", id), []byte("x")); e != nil || !run {
		t.Fatal(e)
	}
	os.Stdout.WriteString("DURABLE\n")
	for {
		time.Sleep(time.Second)
	}
}
func TestOperationProcessCrash(t *testing.T) {
	path := filepath.Join(privateDir(t), "ops")
	key := bytes.Repeat([]byte{7}, 32)
	l, e := OpenOperationLedger(path, key, true)
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$")
	cmd.Env = append(os.Environ(), "EMTP_CRASH_JOURNAL="+path)
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	ready := make(chan bool, 1)
	go func() {
		s := bufio.NewScanner(pipe)
		for s.Scan() {
			if s.Text() == "DURABLE" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("child exited early")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child timeout")
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	cmd.Wait()
	l, e = OpenOperationLedger(path, key, false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	id := Encode(bytes.Repeat([]byte{1}, 16))
	if v, run, e := l.begin(opKey("alice", "write", id), []byte("x")); e != nil || run || v.Status != 409 {
		t.Fatal(v, run, e)
	}
}
