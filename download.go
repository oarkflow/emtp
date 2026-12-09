package emtp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
)

// DownloadChunkLimit fits well within the existing authenticated record budget.
const DownloadChunkLimit = 256 * 1024
const MaxDownloadSize = uint64(1 << 40)
const DownloadMetaRoute = "emtp.download.meta"
const DownloadChunkRoute = "emtp.download.chunk"

// DownloadReader must refer to an immutable, versioned resource snapshot.
// OpenDownload must authenticate/authorize each invocation for the supplied
// principal, return a new handle, and never interpret untrusted IDs as paths.
type DownloadReader interface {
	io.ReaderAt
	io.Closer
}
type DownloadSnapshot struct {
	Revision string
	Size     uint64
	Reader   DownloadReader
}
type OpenDownload func(context.Context, SessionInfo, string) (DownloadSnapshot, error)
type downloadMeta struct {
	Revision string `json:"revision"`
	Size     uint64 `json:"size"`
}

func downloadID(s string) bool {
	if len(s) == 0 || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// NewDownloadGateway adds stateless pull-based streaming over ordinary EMTP
// records. Each bounded chunk is a complete authenticated transaction. There
// is no server-held transfer cursor, arbitrary URL, or unbounded allocation.
// It is intentionally read-only: uploads require a separately qualified sink.
func NewDownloadGateway(open OpenDownload, next Handler) (Handler, error) {
	if open == nil || next == nil {
		return nil, errors.New("download gateway requires authorized snapshot provider and next handler")
	}
	return func(ctx context.Context, route string, body []byte) (int, []byte) {
		if route != DownloadMetaRoute && route != DownloadChunkRoute {
			return next(ctx, route, body)
		}
		info, ok := SessionFromContext(ctx)
		if !ok || info.Principal == "" || info.CredentialID == "" {
			return 403, nil
		}
		if len(body) > 1024 {
			return 400, nil
		}
		// Positional arrays exclude duplicate-key and case-folding ambiguities.
		var fields []json.RawMessage
		if json.Unmarshal(body, &fields) != nil {
			return 400, nil
		}
		var resource, revision string
		var offset, length uint64
		if route == DownloadMetaRoute {
			if len(fields) != 1 || json.Unmarshal(fields[0], &resource) != nil || !downloadID(resource) {
				return 400, nil
			}
		} else {
			if len(fields) != 4 || json.Unmarshal(fields[0], &resource) != nil || !downloadID(resource) || json.Unmarshal(fields[1], &revision) != nil || !downloadID(revision) || !downloadUint(fields[2], &offset) || !downloadUint(fields[3], &length) || length == 0 || length > DownloadChunkLimit || offset > MaxDownloadSize {
				return 400, nil
			}
		}
		if ctx.Err() != nil {
			return 503, nil
		}
		snap, err := open(ctx, info, resource)
		if snap.Reader != nil {
			defer snap.Reader.Close()
		}
		if err != nil {
			return 404, nil
		} // Do not disclose resource existence or policy.
		if snap.Reader == nil || !downloadID(snap.Revision) || snap.Size > MaxDownloadSize {
			return 500, nil
		}
		if route == DownloadMetaRoute {
			b, e := json.Marshal(downloadMeta{snap.Revision, snap.Size})
			if e != nil {
				return 500, nil
			}
			return 200, b
		}
		if revision != snap.Revision {
			return 409, nil
		}
		if offset >= snap.Size || length > snap.Size-offset {
			return 416, nil
		}
		data := make([]byte, int(length))
		n, e := snap.Reader.ReadAt(data, int64(offset))
		if n != len(data) || (e != nil && e != io.EOF) || ctx.Err() != nil {
			clear(data)
			return 503, nil
		}
		return 200, data
	}, nil
}

func downloadUint(raw json.RawMessage, out *uint64) bool {
	// Null unmarshals into zero without error; reject it and all non-decimal forms.
	if len(raw) == 0 || (len(raw) > 1 && raw[0] == '0') {
		return false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return false
		}
	}
	return json.Unmarshal(raw, out) == nil
}
