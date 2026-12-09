# Authenticated pull-based downloads

`NewDownloadGateway` extends the existing encrypted named-route protocol, without changing its wire version or weakening receipt-bound single-record authorization. It provides read-only segmented downloads through ordinary HTTPS, including Nginx and Apache. It does not implement WebSocket/full-duplex transport, uploads, arbitrary HTTP forwarding, automatic retries or persisted browser transfer state.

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

`tests/download.mjs` checks SDK behavior using a mock client. `download_test.go` exercises handler validation and protected-record integration when the pinned Go toolchain is available. Real browser and proxy streaming qualification remains open.
