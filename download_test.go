package emtp

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

type testDownloadReader struct {
	*bytes.Reader
	closed *int
}

func (r testDownloadReader) Close() error { (*r.closed)++; return nil }
func TestDownloadGateway(t *testing.T) {
	data := []byte("0123456789")
	rev := "v1"
	allow := true
	opened, closed := 0, 0
	h, e := NewDownloadGateway(func(_ context.Context, info SessionInfo, id string) (DownloadSnapshot, error) {
		if !allow || id != "file" || info.Principal != "alice" {
			return DownloadSnapshot{}, errors.New("denied")
		}
		opened++
		return DownloadSnapshot{Revision: rev, Size: uint64(len(data)), Reader: testDownloadReader{bytes.NewReader(data), &closed}}, nil
	}, func(context.Context, string, []byte) (int, []byte) { return 204, nil })
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.WithValue(context.Background(), sessionContextKey{}, SessionInfo{Principal: "alice", CredentialID: "dev"})
	check := func(ctx context.Context, route, req string, want int, body string) {
		t.Helper()
		s, b := h(ctx, route, []byte(req))
		if s != want || (body != "" && string(b) != body) {
			t.Fatalf("%s: %d %q", req, s, b)
		}
	}
	check(context.Background(), DownloadMetaRoute, `["file"]`, 403, "")
	check(ctx, DownloadMetaRoute, `["file"]`, 200, `{"revision":"v1","size":10}`)
	check(ctx, DownloadChunkRoute, `["file","v1",2,4]`, 200, "2345")
	for _, bad := range []string{`["file","v1",null,1]`, `["file","v1",0,0]`, `["file","v1",0,262145]`, `["file","v1",-1,1]`, `["file","v1",1e0,1]`, `["file","v1",0,1,0]`, `{"id":"file"}`, `["../file","v1",0,1]`} {
		check(ctx, DownloadChunkRoute, bad, 400, "")
	}
	check(ctx, DownloadChunkRoute, `["file","v1",9,2]`, 416, "")
	rev = "v2"
	check(ctx, DownloadChunkRoute, `["file","v1",0,1]`, 409, "")
	allow = false
	check(ctx, DownloadChunkRoute, `["file","v2",0,1]`, 404, "")
	check(ctx, "other", `[]`, 204, "")
	if opened != closed {
		t.Fatalf("handles leaked: %d/%d", opened, closed)
	}
}
func TestDownloadShortRead(t *testing.T) {
	closed := 0
	h, _ := NewDownloadGateway(func(context.Context, SessionInfo, string) (DownloadSnapshot, error) {
		return DownloadSnapshot{Revision: "v1", Size: 10, Reader: testDownloadReader{bytes.NewReader([]byte("a")), &closed}}, nil
	}, func(context.Context, string, []byte) (int, []byte) { return 404, nil })
	ctx := context.WithValue(context.Background(), sessionContextKey{}, SessionInfo{Principal: "a", CredentialID: "d"})
	code, b := h(ctx, DownloadChunkRoute, []byte(`["file","v1",0,10]`))
	if code != 503 || len(b) != 0 || closed != 1 {
		t.Fatal(code, b, closed)
	}
}

func TestDownloadOverProtectedRecords(t *testing.T) {
	store := NewCredentialStore()
	defer store.Close()
	key := bytes.Repeat([]byte{3}, 32)
	if e := store.Put("d", "alice", key); e != nil {
		t.Fatal(e)
	}
	data := bytes.Repeat([]byte("abc"), 100000)
	closed := 0
	h, e := NewDownloadGateway(func(_ context.Context, info SessionInfo, id string) (DownloadSnapshot, error) {
		if info.Principal != "alice" || id != "file" {
			return DownloadSnapshot{}, errors.New("denied")
		}
		return DownloadSnapshot{Revision: "r1", Size: uint64(len(data)), Reader: testDownloadReader{bytes.NewReader(data), &closed}}, nil
	}, func(context.Context, string, []byte) (int, []byte) { return 404, nil })
	if e != nil {
		t.Fatal(e)
	}
	server, e := New(Config{Origin: origin, Credentials: store, Handler: h})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	p := peerHello(t, server, "d", key, 200)
	for _, tc := range []struct {
		req  string
		want []byte
	}{{`["file","r1",0,262144]`, data[:262144]}, {`["file","r1",262144,37856]`, data[262144:]}} {
		r := p.packet(t, DownloadChunkRoute, []byte(tc.req))
		v := p.read(t, postTest(server, "/emtp/record", r, p.token, origin), r)
		if v.Status != 200 || !bytes.Equal(v.Body, tc.want) {
			t.Fatal("protected chunk mismatch")
		}
	}
	if closed != 2 {
		t.Fatal("resource handles leaked")
	}
}
