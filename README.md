# mailflare-core

Shared Rust core for the Mailflare mobile apps: JMAP client, window-based sync,
SQLite store (WAL + FTS5), persistent action queue and HTML sanitization,
exposed to Swift and Kotlin through UniFFI.

## Layout

| Path | Contents |
|---|---|
| `src/lib.rs` | `MailCore` (the FFI object), `CredentialStore` and `CoreListener` foreign traits |
| `src/store.rs` | SQLite schema, paged queries, window pruning, action queue |
| `src/jmap.rs` | Session discovery and batched JMAP requests |
| `src/sync.rs` | Mailbox, identity and message window sync, `fetch_older` paging, body loading, server search, blob transfer |
| `src/actions.rs` | Replays the persistent queue: keywords, moves, deletes, draft saves and sends |
| `src/compose.rs` | Reply, reply-all, forward and draft templates; text/plain alternative |
| `src/device.rs` | Mailflare's mobile endpoints: password sign-in for a device key, self-revoke, APNs registration |
| `src/sanitize.rs` | ammonia-based sanitizer; remote URLs are kept and blocked by the renderer |
| `swift/Sources/MailflareCore` | Generated Swift bindings (committed) |
| `Package.swift` | Swift package the iOS app depends on (`../mailflare-core`) |

## Build

```bash
cargo test                      # unit tests, no network
scripts/build-ios.sh            # XCFramework (device + simulator) and Swift bindings
scripts/build-ios.sh --debug    # faster, unoptimized
```

`build/` is not committed; run the script after cloning and after any change to
the exported API.

End-to-end checks against a running server (for example `npm run dev` in `../mailflare`):

```bash
MAILFLARE_EMAIL=you@example.com MAILFLARE_KEY=ep_… MAILFLARE_SERVER=http://localhost:3000 cargo run --example smoke
MAILFLARE_EMAIL=you@example.com MAILFLARE_KEY=ep_… MAILFLARE_SERVER=http://localhost:3000 cargo run --example actions
MAILFLARE_EMAIL=you@example.com MAILFLARE_PASSWORD=… MAILFLARE_SERVER=http://localhost:3000 cargo run --example device
```

`device` (needs `MAILFLARE_PASSWORD` instead of a key) signs in with the
account password, checks that a change made by another client arrives through
`Email/changes`, registers a push token and verifies sign-out revoked the key.

`actions` saves a draft with an attachment, downloads it back, sends it to the
account's own address, archives and restores an inbox message, and trashes then
deletes the sent copy.

## Behaviour notes

- `sync` continues from the stored Email state with `Email/changes` (200 per round, created and updated fetched by back-reference, destroyed removed). When the server cannot continue (no change log, expired state, access changed) it falls back to the window: the newest 200 messages per leaf mailbox, diffed by id. The state is read before the window queries, so changes made meanwhile are replayed next time. `fetch_older` pages in 100 more.
- After every sync the core keeps working in the background (`start_upkeep`), one run per account: it reads the newest 100 inbox bodies ahead (`prefetch_bodies` does the same for the messages around the one being read), then pages older mail into each folder (except Trash, Junk and Drafts) up to `set_offline_depth` messages, 1,000 by default, 200 per request. Each page takes the account lock on its own, so a sync never waits long behind it. IMAP folders deeper than the window are compared with the server every 15 minutes (`reconcile_flags`), so mail read or deleted elsewhere is updated.
- Search covers sender, subject, preview and every cached body (`bodies_fts`, migration 8; bodies cached before it are indexed when the store is opened). Each word is matched on its own, so one may be in the subject and another in the body. `search_server` reaches mail beyond what is stored.
- IMAP accounts open one connection per account in IDLE (`start_push`, `stop_push`) and sync the inbox on it when the server reports a change, ending in `SyncFinished` so the app announces new mail. Opening a message reuses a pooled connection for up to 150 seconds instead of connecting for each one.
- An IMAP account may use only one of its servers: an empty host in `MailServerConfig` turns that side off, and `mail_support` says which sides are on. Without the incoming server a sync only sends what is queued, nothing is stored (no folders, no copy of sent mail) and drafts are refused; without the outgoing one `send` is refused.
- `sign_in_with_password` posts to the server's `/api/auth/device` and stores the returned device key like an app password (`auth_kind = 'device'`); `sign_out` revokes it. `MfaRequired` carries the challenge for `complete_mfa`.
- Mailflare's top-level mailbox per address aggregates its children; only role and folder mailboxes are synced so mail is not filed twice. `Folder::Role` lists span every address of the account.
- Every write (`set_seen`, `set_flagged`, `move_messages`, `delete_messages`, `save_draft`, `send`) applies locally and enqueues an action in one transaction; the queue is replayed before every sync and survives restarts. A sync never overwrites a row with a queued change, and never resurrects a row deleted locally.
- Sends and draft saves run in recorded steps (uploads, the draft, the submission) so a replay resumes after the last finished step. Mailflare deletes a draft once it is submitted, so a submission retried after a lost response is recognised as already sent. Actions that keep failing stop after 5 attempts and wait in `outbox()` for `retry_outbox_item` or `discard_outbox_item`.
- Mailflare's `Email/set` only creates drafts and only accepts uploaded blobs as attachments, so forwarding downloads the original attachments and uploads them again.
- `delete_messages` moves to Trash; from Trash or Drafts it deletes permanently (Mailflare's `destroy` semantics).
- Plain `http://` is accepted only for loopback hosts.
