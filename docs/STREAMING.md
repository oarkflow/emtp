# Authenticated pull-based downloads

`NewDownloadGateway` and `NewUploadGateway` extend the existing encrypted named-route protocol, without changing its wire version or weakening receipt-bound single-record authorization. They provide bounded segmented downloads and staged uploads through ordinary HTTPS, including Nginx and Apache. They do not implement WebSocket/full-duplex multiplexing, arbitrary HTTP forwarding, automatic retries or persisted browser transfer state.

## Protocol

| Route | Encrypted request payload | Successful response |
|---|---|---|
| `emtp.download.meta` | JSON positional array `[resourceID]` | JSON `{ "revision": "...", "size": 123 }` |
| `emtp.download.chunk` | JSON positional array `[resourceID, revision, offset, length]` | Exactly `length` raw bytes |

Both routes require a peer credential principal and application-provided authorization on **every** open, even for repeated chunks. The gateway validates IDs (opaque ASCII names, no paths), a fixed array shape, integer ranges, revision, and exact byte count. Maximum chunk 256 KiB; metadata size bound 1 TiB, not a throughput or transfer-size guarantee. Effective session TTL, record count, timeouts and quotas may limit completion substantially. No hidden retry or chunk prefetch. Each chunk is an authenticated EMTP request/response; the browser checks the session ID before and after it and verifies the expected length. Changed revisions return 409; unauthorized/unavailable resources 404; invalid ranges 416; short reads or backend failures 503.

## Go integration

```go
protected, err := emtp.NewDownloadGateway(
    func(ctx context.Context, info emtp.SessionInfo, resourceID string) (emtp.DownloadSnapshot, error) {
        // Resolve an opaque resource ID through the application's authorized
        // metadata store, never by concatenating it with a filesystem path.
        // Return a new immutable, versioned io.ReaderAt + io.Closer handle.
        return authorizedImmutableSnapshot(ctx, info.Principal, resourceID)
    }, existingHandler,
)
if err != nil { return err }
cfg.Handler = protected
// In NewHardened, cfg.AuthorizeRequest must also allow the two download
// routes only when appropriate. The provider must perform object-level ACLs.
```

The application provider must reauthorize the requesting principal and credential for each request, resolve immutable snapshots, assign a new revision whenever bytes or size change, and release resources on error. The gateway closes the returned reader. It never accepts a URL or creates a filesystem path. If the underlying bytes can change while reusing the same revision, this design cannot provide file snapshot consistency. Do not use ordinary mutable files with a static revision. The app must qualify snapshot and authorization behavior, storage confidentiality and limits. Read-only requests should not be registered as durable business-operation routes.

## Uploads

Uploads use five named routes: `emtp.upload.begin` with `[resourceID,size]`, `emtp.upload.status` with `[uploadID]`, `emtp.upload.chunk` with `[uploadID,offset,base64urlBytes]`, and `emtp.upload.commit` / `emtp.upload.abort` with `[uploadID]`. The maximum chunk is 256 KiB and declared size is bounded to 1 TiB. Chunk requests must be exactly sequential; repeated, skipped, overlapping or oversized offsets fail. Every route requires peer mode and calls an application authorization callback.

`NewUploadGateway` intentionally delegates durable staging and atomic publication to the application. `UploadTransaction.Append` must compare the expected offset and durably store bytes before it returns. `Commit` must publish only a complete upload atomically and be idempotent after an uncertain acknowledgement; `Abort` must also be idempotent. `OpenUpload` must verify upload ownership against principal, credential ID and generation and reopen the durable transaction after process restart. The application's store must expire abandoned transfers, enforce quotas and avoid interpreting an ID as a path. A lost response can leave the client uncertain; use `emtp.upload.status` from a new authenticated session to obtain the durable offset, then continue from that byte with the same source. Never resend an old chunk on a new session without checking status.

Browser helper: `uploadStream(client, resourceID, readable, {size})` sends one bounded record at a time. To resume, provide `uploadID` and a stream positioned at the reported offset, and independently ensure it is the exact same source content; matching size alone is insufficient. On cancellation or uncertain delivery, do not silently retry or commit; reconnect, reauthorize and query status. `abortUpload` explicitly retires a staged transfer. The upload record stream reveals lengths and timing, and does not replace HTTPS.

## Browser integration

```javascript
import {openDownload} from '/download.js';
const controller = new AbortController();
const {size, revision, stream} = await openDownload(client, 'opaque-resource-id', {
  chunkSize: 256 * 1024,
  signal: controller.signal,
});
// Use a qualified application-provided WritableStream sink.
await stream.pipeTo(sink);
```

The stream is pulled with high-water mark zero, with one bounded authenticated chunk in progress. Do not run simultaneous requests on the same session. Cancelling the stream stops additional requests; an already in-flight record may complete to preserve the receipt state, but its bytes are not enqueued after cancellation. Abort does not undo remote reads. Reconnect does not silently resume; the application must revalidate the revision, authorization and partial destination. Large results should be consumed incrementally, not assembled into an unbounded Blob. A `ReadableStream` is not itself a file-system API. Metadata and offsets are encrypted inside EMTP records, but TLS and record sizes/timing still reveal traffic patterns.

`tests/download.mjs` checks download SDK behavior using a mock client. Go gateway, browser, full record and proxy streaming qualification still requires the pinned compiler and real browser/proxy hosts. Application transaction durability and immutability are integration responsibilities.
