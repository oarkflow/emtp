package emtp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	UploadBeginRoute  = "emtp.upload.begin"
	UploadStatusRoute = "emtp.upload.status"
	UploadChunkRoute  = "emtp.upload.chunk"
	UploadCommitRoute = "emtp.upload.commit"
	UploadAbortRoute  = "emtp.upload.abort"
	UploadChunkLimit  = 256 * 1024
	MaxUploadSize     = uint64(1 << 40)
)

// UploadInfo describes an application-owned staged upload. ID must be an
// opaque identifier, never a path or bearer credential. Offset is the number
// of bytes durably accepted by the application store.
type UploadInfo struct {
	ID        string `json:"id"`
	Resource  string `json:"-"`
	Size      uint64 `json:"size"`
	Offset    uint64 `json:"offset"`
	ChunkSize uint32 `json:"chunk_size"`
}

// UploadTransaction is a short-lived handle to an application-owned durable
// staged upload. Append must atomically enforce the expected offset and durably
// persist bytes before returning. Commit must atomically publish the complete
// object and be idempotent after an uncertain acknowledgement. Abort must be
// idempotent. Implementations must enforce ownership,
// revision and quota policy; EMTP binds requests to the authenticated peer.
type UploadTransaction interface {
	Info() UploadInfo
	Append(context.Context, uint64, []byte) error
	Commit(context.Context) error
	Abort(context.Context) error
	Close() error
}

// BeginUpload creates a staged transaction after application policy checks.
// OpenUpload reopens it after each record, including after process restart. It
// must enforce ownership before returning a transaction, including principal,
// credential ID and generation; the separate authorizer is an additional
// current-policy check, not a substitute for this object-level ACL.
type BeginUpload func(context.Context, SessionInfo, string, uint64) (UploadInfo, error)
type OpenUpload func(context.Context, SessionInfo, string) (UploadTransaction, error)
type AuthorizeUpload func(context.Context, SessionInfo, string, string) bool

// NewUploadGateway adds bounded resumable uploads using the existing
// receipt-bound record transport. The application owns durable staging,
// ownership checks, cleanup of abandoned transfers, and atomic publication.
// Every route calls authorize, including status, chunks, commit and abort.
func NewUploadGateway(begin BeginUpload, open OpenUpload, authorize AuthorizeUpload, next Handler) (Handler, error) {
	if begin == nil || open == nil || authorize == nil || next == nil {
		return nil, errors.New("upload gateway requires begin, open, authorize and next handlers")
	}
	return func(ctx context.Context, route string, body []byte) (int, []byte) {
		if route != UploadBeginRoute && route != UploadStatusRoute && route != UploadChunkRoute && route != UploadCommitRoute && route != UploadAbortRoute {
			return next(ctx, route, body)
		}
		info, ok := SessionFromContext(ctx)
		if !ok || info.Principal == "" || info.CredentialID == "" || len(body) > 400*1024 {
			return 403, nil
		}
		var fields []json.RawMessage
		if json.Unmarshal(body, &fields) != nil {
			return 400, nil
		}
		if route == UploadBeginRoute {
			var resource string
			var size uint64
			if len(fields) != 2 || json.Unmarshal(fields[0], &resource) != nil || !downloadID(resource) || !downloadUint(fields[1], &size) || size > MaxUploadSize {
				return 400, nil
			}
			if !authorize(ctx, info, resource, "begin") {
				return 403, nil
			}
			u, err := begin(ctx, info, resource, size)
			if err != nil {
				return 409, nil
			}
			if !validUploadInfo(u) || u.Resource != resource || u.Size != size || u.Offset != 0 {
				return 500, nil
			}
			return uploadJSON(u)
		}
		var id string
		if len(fields) == 0 || len(fields) > 3 || json.Unmarshal(fields[0], &id) != nil || !downloadID(id) {
			return 400, nil
		}
		tx, err := open(ctx, info, id)
		if err != nil || tx == nil {
			return 404, nil
		}
		defer tx.Close()
		u := tx.Info()
		if !validUploadInfo(u) || u.ID != id {
			return 503, nil
		}
		action := "status"
		if route == UploadChunkRoute {
			action = "chunk"
		}
		if route == UploadCommitRoute {
			action = "commit"
		}
		if route == UploadAbortRoute {
			action = "abort"
		}
		if !authorize(ctx, info, u.Resource, action) {
			return 403, nil
		}
		switch route {
		case UploadStatusRoute:
			if len(fields) != 1 {
				return 400, nil
			}
			return uploadJSON(u)
		case UploadChunkRoute:
			var offset uint64
			var encoded string
			if len(fields) != 3 || !downloadUint(fields[1], &offset) || json.Unmarshal(fields[2], &encoded) != nil {
				return 400, nil
			}
			chunk, e := base64.RawURLEncoding.DecodeString(encoded)
			if e != nil || len(chunk) == 0 || len(chunk) > UploadChunkLimit || offset != u.Offset || uint64(len(chunk)) > u.Size-u.Offset {
				clear(chunk)
				return 416, nil
			}
			defer clear(chunk)
			if e = tx.Append(ctx, offset, chunk); e != nil {
				return 409, nil
			}
			return uploadJSON(tx.Info())
		case UploadCommitRoute:
			if len(fields) != 1 || u.Offset != u.Size {
				return 409, nil
			}
			if err := tx.Commit(ctx); err != nil {
				return 503, nil
			}
			return 200, nil
		case UploadAbortRoute:
			if len(fields) != 1 {
				return 400, nil
			}
			if err := tx.Abort(ctx); err != nil {
				return 503, nil
			}
			return 200, nil
		default:
			return 400, nil
		}
	}, nil
}

func validUploadInfo(u UploadInfo) bool {
	return downloadID(u.ID) && downloadID(u.Resource) && u.Size <= MaxUploadSize && u.Offset <= u.Size && u.ChunkSize > 0 && u.ChunkSize <= UploadChunkLimit
}

func uploadJSON(v UploadInfo) (int, []byte) {
	b, err := json.Marshal(v)
	if err != nil {
		return 500, nil
	}
	return 200, b
}

// UploadError can be wrapped by store adapters to preserve useful server-side
// diagnostics without returning storage details to the peer.
type UploadError struct {
	Op  string
	Err error
}

func (e *UploadError) Error() string { return fmt.Sprintf("upload %s failed", e.Op) }
func (e *UploadError) Unwrap() error { return e.Err }
