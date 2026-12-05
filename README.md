# Presage

![CI Build](https://github.com/whisperfish/presage/workflows/Build/badge.svg)
![License](https://img.shields.io/github/license/whisperfish/presage)
[![API Docs](https://img.shields.io/badge/docs-presage-blue)](https://whisperfish.github.io/presage/presage)

A Rust library that helps building clients for the [Signal Messenger](https://signal.org/en/), using [libsignal-service-rs](https://github.com/whisperfish/libsignal-service-rs). It is designed to provide everything you need to get started.

## Fork notes

This fork (adrighem/presage) backs [signal-purple](https://github.com/adrighem/signal-purple). It tracks upstream by merging `whisperfish/presage` `main`; the last sync is 2026-12-05, up to `529da9b1`. It depends on the matching fork of libsignal-service-rs. Where it differs from upstream:

- **Store.** One SQLite connection, so protocol read-modify-write transactions cannot race. Pre-key uses are tied to the session write: a failed session write keeps the pre-keys for the redelivered message.
- **Receiving.** An envelope that hits a transient store error is retried, then left unacknowledged for redelivery instead of skipped. Pre-keys are refreshed after `QueueEmpty` rather than at stream start. Contact profiles are fetched by spawned workers, and `QueueEmpty` waits for them.
- **Contacts.** The primary device's contact sync (`request_contacts`, `Received::Contacts`) is kept next to upstream's storage service sync.
- **Groups.** Storage service group reconciliation and `leave_group`.
- **Client state.** Message projection tracking, an encrypted outbox and gated identity changes in the SQLite store.
- **Switches.** `set_link_previews_enabled` and `set_delivery_receipts_enabled` let a client that does these itself turn them off.

Features:

- [x] Local storage with [sqlx](https://crates.io/sqlx) and `sqlite` (see #287) with optional encryption with `sqlcipher` (fixed in #335)
- [x] Registration
  - [x] SMS
  - [x] Voice call
- [x] Link as secondary device from Android / iOS app (like Signal Desktop)
- [x] Contacts and groups (synchronized from the storage service) and profiles
- [x] Settings and blocked contacts (synchronized from the storage service)
- [x] Messages (incoming and outgoing), with edits, deletes and receipts
- [x] Fetch, decrypt and store attachments
- [x] Stickers
- [x] Stories

## Instructions

Add the following to your `Cargo.toml`:

```toml
[dependencies]
presage = { git = "https://github.com/whisperfish/presage" }
presage-store-sqlite = { git = "https://github.com/whisperfish/presage" }
```

and look at the generated Rust documentation of the `Manager` struct to get started.

### Enable CDSI (Contact Discovery)

The secure contact discovery (from phone numbers) feature depends on `libsignal-net` which chose to depend on `boringSSL`. Unfortunately, we rely on `sqlcipher` which is only compatible with `OpenSSL` > 3.x (their APIs are incompatible, but share names).

To use `cdsi` you can use our fork of libsqlite3-sys with a custom encryption provider written in Rust, like so in your `Cargo.toml`:

```toml
presage = { git = "https://github.com/whisperfish/presage" }
presage-sqlite = { git = "https://github.com/whisperfish/presage", default-features = false, features = ["cdsi"] }

[patch.crates-io]
libsqlite3-sys = { version = "0.36.0", git = "https://github.com/whisperfish/rusqlite", rev = '2a42b3354c9194700d08aa070f70a131a470e7dc' }
```

## Demo CLI

Included in this repository is a nearly fully functional CLI that can serve as an example to build your client (you can also use it to query your `presage` database):

```
# print help section
cargo run -- --help

# link as secondary device, a PNG with a QR code to scan should open
cargo run -- link-device --device-name presage

# start receiving messages
cargo run -- receive
```
