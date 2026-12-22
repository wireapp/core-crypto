# Release Notes

## Unreleased

- `wipeConversation` now also wipes pending conversations instead of erroring if the conversation happens to be pending.

- There exists a new top-level function `supportedCipherSuites` exposing the list of supported cipher suites.

- `DecryptedMessage` has a new variant, `Reinit`. A commit that reinitializes a conversation, for example to switch
  cipher suites, decrypts to it instead of `Commit`. It carries the ID and cipher suite of the conversation's successor.
  The old conversation can't be used any more; join the successor when its welcome arrives. If you match exhaustively on
  `DecryptedMessage`, handle the new variant.

- Conversations can be reinitialized, for example to switch cipher suites. `reinitConversation` sends the reinit commit
  and suspends the conversation. Commit that transaction, then call `completeConversationReinit` in a new one with a
  credential and a key package for every other member in the new cipher suite. It creates the successor, sends the
  welcome, and deletes the old conversation. The successor keeps the conversation's external senders, so a conversation
  with external senders can only be reinitialized to a cipher suite with the same signature scheme.

- `MlsError` has a new variant, `PredecessorNotReinitialized`. `processWelcomeMessage` raises it for a welcome to the
  successor of a conversation whose reinit commit hasn't been decrypted yet. Keep the welcome, decrypt the pending
  messages of the old conversation, then process the welcome again.

- Most functions are now synchronous. Only those that send something, call your code, or wait for exclusive access to
  the database are still async:

  - `transaction` and `historyClient` on `CoreCrypto`
  - `setConversationCredential`, `addClientsToConversation`, `removeClientsFromConversation`, `updateKeyingMaterial`,
    `commitPendingProposals`, `reinitConversation`, `completeConversationReinit`, `joinByExternalCommit`,
    `enableHistorySharing`, `disableHistorySharing` and `checkCredentials` on the transaction context
  - `addTrustAnchor`, `removeTrustAnchor` and `addIntermediateCert` on `PkiEnvironment`
  - `finalize` on `X509CredentialAcquisition`
  - `updateKey` on `Database`, opening a database at a location, and `migrateDatabaseKeyTypeToBytes`

  In Swift, remove the `await` from calls to all others. They now run on the calling thread, so avoid calling them from
  the main actor. In Kotlin, they are no longer `suspend` functions, and existing calls keep compiling. In the native
  TypeScript package, they return their result directly instead of a promise, and `PkiEnvironment.create(…)` is now
  `new PkiEnvironment(…)`. The browser package still returns promises.

- In TypeScript, the callback passed to `transaction` can now return a value instead of a promise.

- A transaction no longer waits for operations you started but didn't await. If one is still running when the
  transaction callback returns successfully, the transaction is rolled back and an error is raised. If the callback
  fails, the transaction is rolled back right away and the operation fails. Await every operation before returning from
  the callback.

### Bug fixes

- The `decrypt_message` API has changed. Decryption now produces a list of outcomes, and several error variants were
  removed.
- CC now checks the conversation ID of transient and targeted messages during decryption; non-matches are rejected.
- The epoch observer now receives epoch change notifications in several cases for which those notifications were
  accidentally omitted in the past.
- A commit is no longer discarded when sending it fails with an error other than `MessageRejected`, such as a timeout.
  If the delivery service accepted it, the client merges it when it arrives, instead of falling behind the conversation.
  This needs the transaction to be committed after the error.
- The JVM, Android and KMP packages are now compiled with Kotlin 2.4. Projects using them need at least Kotlin 2.3 to
  read them.
- We've removed the `exportDatabaseCopy` function from Android/iOS as no client was using it.

### Kotlin Multiplatform

- The package is now built with OxiKT (<https://oxikt.dev>) instead of Gobley, and depends on `dev.oxikt:runtime`
  instead of Gobley's runtime.

- Android projects need to compile against at least SDK 37 (`compileSdk = 37`), which the OxiKT runtime requires.

- The JVM jar now contains the native library for aarch64 macOS, aarch64 and x86_64 Linux, and x86_64 Windows. Before,
  it only contained aarch64 macOS and x86_64 Linux.

### MLS

- CoreCrypto's openmls fork is now rebased onto upstream openmls. The database is migrated the first time it's opened.
  Conversations, credentials and key packages carry over, with these exceptions:

  - A pending external join is dropped. Call `joinByExternalCommit` again.
  - A commit that was sent but not yet merged is dropped. Decrypting it is handled as for any other commit the client
    cleared, described below.
  - A conversation that can't be converted is deleted, and a warning is logged. Rejoin it with `joinByExternalCommit`.
  - A key package that can't be converted is deleted, and a warning is logged. Check `getKeyPackages` after the upgrade
    and upload new key packages if needed.

- History secrets are encoded differently. `coreCryptoHistoryClient` in CoreCrypto 12 can't read secrets made by
  CoreCrypto 11, and vice versa.

- A welcome or external join with a rejected credential now fails with "Rejected credential", instead of an openmls
  validation error. A message that brings in such a credential is rejected with `UntrustedCredential`.

- Adding a member, or processing a welcome or external join, now fails with "client presented an invalid identity" if a
  credential has no identity CoreCrypto can read, such as an X509 certificate without a `wireapp://` client ID. A
  message that brings in such a credential is rejected with `MalformedCredential`. The old openmls fork rejected these
  credentials too, with an openmls error. A `wireapp://` client ID whose device ID isn't hexadecimal, or doesn't fit in
  64 bits, is now also unreadable. The old fork accepted it.

- Decrypting a commit the client sent itself, but cleared or lost, now merges it if it has no update path and no other
  commit is pending, instead of failing with `SelfCommitIgnored`. A commit that only adds members has no update path.
  Commits with an update path will still be rejected.

- A message that arrives too far behind its sender's later messages to be decrypted is now rejected with
  `MessageEpochTooOld`, not `DuplicateMessage`, even when it's from the current epoch. Then `messageEpoch` equals
  `groupEpoch`. CoreCrypto can't tell whether it was decrypted before, so treat it as a message that couldn't be
  decrypted rather than dropping it silently.

## CoreCrypto 12

### v12.0.0 - 2026-12-14

#### TypeScript (Browser)

- Removed `Database.close()`. Calls can be removed as it was a noop.

- The wasm module moved from `dist/autogenerated/wasm-bindgen/index_bg.wasm` to `dist/core_crypto_ffi.wasm`. If you pass
  its location to `initWasmModule`, or your bundler or server copies it by path, update the path. If you call
  `initWasmModule()` without a path, it now loads the module from next to `corecrypto.js`.

- CoreCrypto now runs in a dedicated web worker, which `initWasmModule()` starts from `dist/worker.js`. Serve that file
  next to `corecrypto.js`. Bundlers that understand `new URL("./worker.js", import.meta.url)` pick it up themselves.

- After a panic in CoreCrypto, or once its worker goes away, the worker stops for good. The call that panicked rejects
  with an error named `RuntimeError`, and every other pending or later call rejects with an error named
  `ChannelClosedError` instead of hanging.

- `initWasmModule()` takes an options object instead of a path: `initWasmModule({ ... })`. In the options, `path` is
  optional, as before. `onFatal` is a required async callback, called once the worker has stopped for good.
  `onUncaughtWorkerError` is an optional async callback, called with errors that nothing in the worker catches, and with
  unhandled rejections there. If it's omitted, they're logged to the console.

- Browsers no longer need to support JSPI.

- Every call into CoreCrypto now returns a promise. Add `await` where a call didn't need one before. In particular:

  - Regular constructors became static `create` methods: `new ClientId(...)` is now `await ClientId.create(...)`.
  - So do module-level functions such as `version`, `buildMetadata`, `cipherSuiteDefault` and `cipherSuiteFromU16`.
  - Where a type implements `toString`, it's now `asyncToString`. `toString` falls back to JavaScript's default.

- `CoreCryptoLogger.log` stays synchronous, but CoreCrypto no longer waits for it. If it throws, the error is only
  reported to the console. Log messages can also arrive after their caller has returned, so code that inspects logs
  right after awaiting a call may need to wait for them.

- Databases are stored in a different directory in OPFS. A CoreCrypto 11 database moves there the first time it's
  opened, with the same location and key.

## CoreCrypto 11

### v11.0.7 - 2026-12-09

- Browser: opening a database that CoreCrypto 12 moved into its OPFS pool moves the database back, with all changes made
  by CoreCrypto 12. This makes it possible to downgrade from CoreCrypto 12. Earlier versions open an empty database
  instead. While CoreCrypto 12 still has the pool open, e.g. in another tab, opening the database fails; it succeeds
  once that tab is closed.
- Browser: remove the logs around OPFS VFS worker calls added in v11.0.5. They were written for every file operation and
  flooded the logs.

### v11.0.6 - 2026-12-08

- TypeScript: `transaction` no longer swallows errors that happen after the callback succeeded, such as a failed commit.
  It used to resolve with the callback's result even though nothing was persisted. It now rejects with that error.

### v11.0.5 - 2026-12-07

- Browser: add logs when suspending on/returning from the opfs vfs worker
- Browser: increase the opfs vfs worker timeout from 2s to 5s

### v11.0.4 - 2026-12-02

- Browser: fix migration aborting by avoiding unnecessarily re-creating indexes during migration which fails when
  unreadable values exists in the database.

### v11.0.3 - 2026-11-30

- Browser: the legacy IndexedDB v5-to-v6 migration skips unreadable credentials and signature keypairs. Credentials with
  no surviving matching keypair are dropped. An upgrade interrupted after credential conversion can now resume.
- Browser: the legacy IndexedDB v6-to-v7 migration drops unreadable MLS groups and credentials, including credentials
  whose ciphersuite cannot be determined from the surviving groups.
- Browser: the legacy IndexedDB v7-to-v8 migration drops unreadable MLS groups and credentials so later migrations can
  proceed with the surviving records.
- Browser: the legacy IndexedDB v8-to-v9 migration skips unreadable credentials and copies the surviving credentials
  into the replacement store.
- Browser: the legacy IndexedDB v10-to-v11 migration drops unreadable MLS groups and preserves readable groups.

### v11.0.2 - 2026-11-21

- InvalidCredentials is now a typed error. Clients can now catch and swallow it to avoid a transaction rollback.

#### Bug fixes

- Recreating a `PkiEnvironment` now preserves revocations from stored CRLs.

### v11.0.1 - 2026-11-13

#### Bug fixes

- CoreCrypto now notices when another process (i.e. NSE) has written to the DB. In that case, it clears all MLS and
  Proteus caches, so that fresh state is loaded on-demand from the DB.
- Aborted transactions and failed commits now also clear the Proteus cache, so they are no longer left ahead of the DB.
- It's now possible to rotate an existing x509 credential with a new x509 credential which has the same public key.
- iOS: A file lock now protects migration of the keystore salt avoiding potential concurrent access from separate
  processes.
- CRL handling has been fixed such that revoked X509 certificates immediately cause credentials relying on them to be
  invalidated. Previously revocation was having an effect only after reconstructing the `PkiEnvironment`.

### v11.0.0 - 2026-10-30

- CoreCrypto now supports encrypting and decrypting transient messages. Transient messages are encrypted and decrypted
  for/from group members without affecting the cryptographic state of the group, which enables their use case: to be
  distributed only to currently online group members.

- CoreCrypto now also supports encrypting and decrypting targeted messages. A Targeted message is encrypted for a single
  group member specifically. This enables the long-awaited read receipts feature for MLS. Regular MLS messages aren't a
  good fit for read receipts because of the massive amount of irrelevant messages that would need to be distributed.

- CoreCrypto now has support for 11 post-quantum cipher suites, as defined by the
  [draft](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.html). Specifically, support has been added
  for the 6 cipher suites that use hybrid (post-quantum + classical) key-exchange mechanisms:

  - `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`
  - `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`
  - `MLS_128_MLKEM768P256_AES128GCM_SHA256_P256`
  - `MLS_128_MLKEM768P256_AES256GCM_SHA384_P256`
  - `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`
  - `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384`

  as well as the 5 cipher suites that use pure post-quantum key-exchange mechanisms:

  - `MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519`
  - `MLS_128_MLKEM768_AES256GCM_SHA384_P256`
  - `MLS_192_MLKEM1024_AES256GCM_SHA384_P384`
  - `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`
  - `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87`

  Note that only 3 of the 11 cipher suites use post-quantum signatures (ML-DSA), and that using x509 credentials with
  post-quantum signatures is not yet supported.

- The E2ei error type now contains typed sub errors (similar to the mls and proteus error types). Code reading
  `CoreCryptoError.E2ei.e2eiError` as a string must now match on the `E2eiError` variants instead.

- The `thumbprint` of a `WireIdentity` is now always computed with SHA-256, regardless of the cipher suite. It used to
  be computed with the cipher suite's hash algorithm.

- `e2eiIsPkiEnvSetup` has been removed. You can call `getPkiEnvironment` to see if it is set.

- `e2eiIsEnabled` has been removed. You can use `findCredentials` to check whether an X509 credential for a given cipher
  suite exists.

- `proteusNewPrekey` is deprecated; use `proteusNewPrekeyAuto` instead.

- Rendering a `DeserializedClientId` (its `toString`/`Display`) now reproduces the client id it was deserialized from.
  It previously rendered the device id as a fixed-width 16-character hex string, so for a device id with leading zero
  nibbles — about one in sixteen — the result did not match the client id, and did not match the `wireapp://` subject
  alternative name of the device's E2EI certificate either. `DeviceId.toHexString` is unchanged and remains fixed-width;
  a client id is not a hex-encoded binary value, and only the unpadded form appears in a client id.

- `ClientId.deserialize` can now fail. Calling `deserialize` on history client ids throws a `CoreCryptoError`.

- The documentation for `addCredential` previously stated that credentials registered with a single client must be
  distinct in credential type, signature scheme, and creation timestamp, and that you therefore had to wait a full
  second between registrations. This was never true of any released version; we fixed it before releasing 10.0.0. If you
  added a delay between `addCredential` calls to comply, you can remove it.

- `CoreCryptoContext.setData` is now a synchronous function, not async.

#### TypeScript

- TypeScript (browser): the encrypted keystore now uses SQLite on OPFS through JSPI. IndexedDB keystores (CoreCrypto
  v9.x and earlier) migrate automatically. A temporary VFS based on IndexedDB was used in CoreCrypto 10.x, which is now
  unsupported. Any instance initialized on CoreCrypto 10.x will result in an error. It is not migrated and must be
  discarded.

- Browsers using CoreCrypto must support JSPI. See the _JS Promise Integration_ row
  [here](https://webassembly.org/features/?categories=browsers).

- browser and native packages are now released separately under `@wireapp/core-crypto` and
  `@wireapp/core-crypto-native`, respectively.

- `Database.inMemory` is now a synchronous function, not async.

- `Database.close()` is deprecated. However, if you need to open a database in one place and later in another, call
  `Database.uniffiDestroy()`, as well as calling `.uniffiDestroy()` on any `CoreCrypto` or `PkiEnvironment` instance
  holding that databse. Otherwise opening a new database will cause an `SQLITE_BUSY` error (manifesting as
  `CoreCryptoError.Other`).

- Browser: `reseed` now requires the entropy seed to be exactly 32 bytes long. It previously accepted any seed of at
  least 32 bytes and silently used only the first 32, discarding the rest; a caller who gathered more entropy than
  CoreCrypto consumes had no way to discover that portions were ignored. Seeds shorter than 32 bytes were already
  rejected, and a 32-byte seed behaves exactly as before, so only callers who were passing a longer seed are affected.
  Note also that `reseed` replaces the CSPRNG's state outright rather than mixing the new seed into it.

#### iOS/Swift

- The database path is no longer required to stay the same across CoreCrypto instances. In previous versions of
  CoreCrypto, the database path was used to look up salt values for the database encryption. This is no longer the case,
  and the salt values are now stored in a file in the same directory as the CoreCrypto database. For existing clients
  the database must be opened once with the old path in order for a migration to be performed.

- `CoreCryptoContext.removeKeyPackage` and `CoreCryptoContext.removeKeyPackageFor` are now synchronous functions, not
  async.

#### Kotlin

- the JVM, Android and KMP packages are now published to Wire's Maven repository, <https://maven.wire.com>, instead of
  Maven Central. Add `maven { url = uri("https://maven.wire.com") }` to your repositories. Earlier releases remain on
  Maven Central.

- Timestamps (Instant) are now using `kotlin.time` instead of `kotlinx.datetime`.

- transactions are now cancellable. This applies to all Kotlin bindings: jvm, android and kmp.

- The macos/ios targets now have a file lock guarding against concurrent access from separate CoreCrypto instances.

- `CoreCryptoContext.removeKeyPackage` and `CoreCryptoContext.removeKeyPackageFor` are now synchronous functions, not
  async.

#### Bug Fixes

- Fixed a bug in the data migrations. This applies to clients upgrading from v9. The bug caused exactly one credential
  to be migrated to the v10 data format, effectively at random. The fix causes them all to be propagated.

- Fixed a bug in the data migrations. This applies to clients upgrading from v9. This bug caused e2ei-enrolled clients
  to lose all credentials for which both the basic and x509 versions were present in the database, causing them to
  additionally lose all conversations using those credentials.

- `CoreCryptoContext.removeKeyPackagesFor` now more narrowly removes key packages matching the provided credential's
  type and public key, not just its key

- `ExternalSender.parseJwk`, and `ExternalSender.parse` when given a JWK, now return ECDSA keys (P-256, P-384 and P-521)
  as uncompressed points, as RFC 9420 requires. They used to return compressed points, unlike for keys in raw form.

## CoreCrypto 10

### v10.5.3 - 2026-09-23

- Fixed duplicate existing pending messages leading to database migration to fail. From now on, duplicate pending
  messages will be ignored.

- Fixed receiving too many out-of-order buffered messages could result in processing the commit to fail, putting the
  group into an invalid and irrecoverable state. Now, processing the buffered messages is done on a best-effort basis
  and cannot on its own put the group into an invalid state.

### v10.5.2 - 2026-09-09

- Fixed a migration issue impacting Web only. Web clients who had previously upgraded to a version between 10.0.0 and
  10.5.1 silently lost all their credentials, and the absence of these credentials caused their conversation state to be
  deleted, essentially forcing the client to recreate itself and rejoin every conversation.

  This fix cannot restore the lost credentials, but clients newly upgrading from a pre-10.x DB to 10.x after this fix no
  longer lose their credentials or conversations.

### v10.5.1 - 2026-09-08

- The 10.5.0 release fixed a migration issue for clients that had never run a CoreCrypto version in the range from
  10.2.0 to 10.4.0. This release fixes it for clients coming from that version range.

### v10.5.0 - 2026-09-04

- Operations in a CoreCrypto transaction now write to the database as they happen, within a real database transaction,
  instead of being buffered in memory and replayed at commit time. Atomicity is unchanged: nothing is visible to another
  process until the transaction commits, and a rollback still undoes everything. The observable differences are:

  - A keystore error is raised by the operation which caused it, rather than by `transaction()` at commit time.
  - A rejected write no longer poisons the transaction. If you catch the error inside the callback and carry on,
    everything else in the transaction still commits.
  - Reads performed outside the transaction, while a transaction is in flight, observe its uncommitted writes.
    Previously they observed the state as of the start of the transaction.
  - If SQLite rolls a transaction back on its own initiative, subsequent operations on that transaction now fail with an
    "unexpectedly rolled back" error instead of operating directly on the database without the possibility of rollback.

- Failures to delete keystore records are now reported. Several cleanup paths — clearing a conversation's buffered
  messages and commits, discarding superseded encryption keypairs — previously discarded the error and reported success,
  as a consequence of the old behavior where errors only propagated at commit time.

- When `processWelcomeMessage` fails to persist the new conversation, the key package the welcome consumed is restored
  reliably. Previously restoration only worked if the key package had been created in an earlier transaction; a key
  package created in the same transaction was lost, along with its private keys.

- Relax a DB primary key constraint that caused migration from basic to x509 credentials to break.

- Fix a DB migration issue that surfaced during client initialization.

### v10.4.0 - 2026-08-19

- `PkiEnvironment` now supports adding multiple trust anchors. Previously, `addTrustAnchor` replaced any existing trust
  anchor. Get all added trust anchor certificates via `getTrustAnchors`. Remove a trust anchor via `removeTrustAnchor`
  by providing the Subject Public Key Info (SPKI) fingerprint.

- Fixes a bug which caused MLS messages that arrived out of order to be discarded instead of buffered for replay.

  When a message for epoch `n + 1` arrived while the conversation was still in epoch `n`, CoreCrypto buffered it in the
  database, but a stale foreign key constraint rejected that write for every conversation which had already been
  established. The message was never replayed once the epoch advanced, producing a keystore error based on Sqlite
  `ConstraintViolation, 787` instead.

  This bug affected versions 10.0.0-10.3.0; earlier versions had foreign key constraint checks disabled.

- Wiping a conversation, or abandoning an external join which the delivery service rejected, now also discards the
  messages and commits that conversation had buffered. Previously those rows stayed in the database indefinitely, with
  nothing able to read or remove them. This does not remove existing stale rows, but prevents new ones from leaking into
  the database.

- Operations within a CoreCrypto transaction are now applied to the database in the order they were performed, and all
  reads within a transaction reflect earlier writes in that same order. Previously reads would sometimes but not always
  reflect writes within the transaction, and operations would be played back into the database in arbitrary order
  (hashmap).

- `proteusNewPrekeyAuto` still reuses the ids of deleted prekeys before allocating new ones, but no longer ensures that
  those ids are reused in strictly ascending order.

### v10.3.0 - 2026-08-07

- `DecryptedMessage` is now an enum with `Text`, `Commit`, and `Proposal` variants. For migration, see the migration
  guide.

- Fixes a bug which caused stored Proteus sessions to be established afresh rather than loaded, discarding the session
  state already in the database. Every release from v10.0.0 through v10.2.0 is affected.

  Proteus sessions are keyed by a text identifier, which the generated lookup query bound as binary data. SQLite never
  considers a binary value equal to a text one, so the query matched no rows, and a stored session appeared not to
  exist. CoreCrypto holds up to 200 recently used sessions in memory, which hid this until that cache went cold: on a
  restart, on a new CoreCrypto instance, or once more than 200 sessions had been used. Code which asks
  `proteusSessionExists` before deciding whether to establish a session — as `proteusDecryptSafe` does — was answered
  "no" for every stored session, and the replacement session it then established overwrote the state that was in the
  database all along. The same fault caused `proteusSessionDelete` to delete nothing while reporting success, and
  affected lookups of CRLs and E2EI intermediate certificates by their string identifiers.

  CoreCrypto cannot repair an affected database. It has no way to distinguish a session which ought to still be there
  from one whose deletion silently failed, and overwritten session state is not recoverable. Clients which have that
  context may wish to implement a repair pass of their own.

- `proteusSessionExists` now returns an error, rather than `false`, when a session is stored but cannot be loaded.
  Treating a failed load as an absent session is what allowed the bug above to overwrite live state, so code which
  establishes a session in response to `false` no longer does so in that case. `proteusDecryptSafe` likewise returns the
  error instead of establishing a replacement session.

### v10.2.0 - 2026-07-28

- Key packages are retained in case of a `ConversationAlreadyExists` error during `processWelcomeMessage()`, however,
  only if the key package was created in an earlier CoreCrypto transaction.
- Unified Database layer for browser and native platforms

### v10.1.1 - 2026-07-21

- Swift/iOS: CoreCrypto transactions are now cancellable

### v10.1.0 - 2026-07-20

- Skipped this release due to issues with the release pipeline. Do not use this CoreCrypto version.

### v10.0.0 - 2026-06-23

- Reworked E2EI
- New Database API
- New PKI Environment API
- New Credential API
- TS-Native library
- Reworked client id constructor to take typed data instead of a byte string

## CoreCrypto 9

## v9.3.5 - 2026-10-08

- Fixes an issue with how commit delays are calculated which could lead to collisions between other members of a group,
  which in turn leads to commit congestion.

- web: Fixes a wasm panic when a transaction callback throws a value that can't be serialized. The panic left the cc
  instance unusable. Only values that look like a `CoreCryptoError` reached the affected code, so this was unlikely to
  be hit in practice.

### v9.3.4 - 2026-04-30

Fixes an issue that could cause _epoch observer_ events to be emitted for epoch changes that would not (yet) actually be
persisted to the CoreCrypto database. This is relevant if the CoreCrypto instance is used inside the event handler of
the _epoch observer_ (e.g., to update the exported secret). If you created a CoreCrypto transaction inside the handler
and didn't use the CoreCrypto instance directly, this fix is irrelevant.

### v9.3.3 - 2026-03-31

- no more errors when deleting a non-existent credential

### v9.3.2 - 2026-03-18

- serialize structs into camelCase

### v9.3.1 - 2026-03-18

Fixes an enum representation bug on web.

### v9.3.0 - 2026-02-20

Lidl compat: Ios and Android can now export a compacted version of the CC database, retaining its encryption. This is
only relevant for Lidl builds and should be ignored by everyone else.

### v9.2.1 - 2026-02-17

Upgrades openssl to version 3.5.5 (used on Android and iOS for encryption at rest).

### v9.2.0 - 2026-02-05

Kotlin changes:

- expose the enitre read-only API on the `CoreCrypto` type. This allows performing arbitrary read-only operations on
  data while a transaction is running (e.g., in an `EpochObserver` event).

- Introduce `KotlinInstant` type

### v9.1.3 - 2025-12-18

Upgrades the binding generator (uniffi 0.29.5) to include a crash fix for Android

### v9.1.2 - 2025-11-05

This release fixes a bug in the TypeScript bindings where the commit delay could in some situations be undefined when
receiving a proposal.

### v9.1.1 - 2025-10-24

This release fixes the issue where `libcore_crypto_ffi.so` had segments aligned on 4k instead of 16k on Android
platforms.

### v9.1.0 - 2025-09-29

> [!NOTE]
> Even though this is a minor version bump, it contains a breaking change. See below for more information.

- added typescript structured errors
- fix the message rejected reason not being propagated on web
- improvements to logs when epochs advance

#### Features

- Web: structural errors

  ##### Example Usage

  Extract the abort reason given via an `MlsTransportResponse`

  ```typescript
  try {
      // send a commit that is rejected by the DS
  } catch (err) {
    if(isMlsMessageRejectedError(err)) {
      const rejectReason = err.context.context.reason;
      // other things you want to do with this error...
    } else {
        // log error
    }
  }
  ```

  Extract the proteus error code

  ```typescript
  try {
      // look for a proteus session that doesn't exist
  } catch (err) {
    if(isProteusSessionNotFoundError(err)) {
      const errorCode = err.context.context.errorCode;
      // other things you want to do with this error...
    } else {
        // log error
    }
  }
  ```

#### Bug Fixes

- Web: fixed the abort reason of an `MlsTransportResponse` not being forwarded to rust.

#### Breaking Changes

- `proteusErrorCode` field was removed from the root error type, you can get it from the nested context now (see above).
  Affected platforms: web

### v9.0.1 - 2025-09-18

#### Breaking Changes

- v9.0.0 had erroneously renamed `migrateDatabaseKeyTypeToBytes` to `migrateDbKeyTypeToBytes`. This has been fixed, and
  `migrateDatabaseKeyTypeToBytes` is usable again on all platforms.

  Affected platforms: Android

#### Bug Fixes

- Kotlin documentation is now correctly generated and deployed.

### v9.0.0 - 2025-09-16

- we're now tying the Kotlin wrapper more closely to the generated bindings which allows for greater velocity when
  making changes in code that affects our API - this causes most of the breaking changes in this release
- removed cryptobox migration API
- in Swift, added protection against concurrent access from multiple core crypto instances
- added implicit obfuscation of sensitive data in logs
- reworked the entire build system and CI

> [!NOTE]
> In this release we include a fix for missing artifacts in our Web release. The faulty release process affects all
> `8.x` versions. Therefore, instead of migrating from any version < `8.x` to `8.x`, directly migrate to this version.

#### Breaking Changes

- Removed support for migrating CoreCrypto database to version 1.

  Affected platforms: Web

  Databases saved by CoreCrypto versions older than 2.0 cannot be migrated anymore.

- Removed `proteusCryptoboxMigrate`.

  Affected platforms: all

  Support for Cryptobox migration has been removed.

  Migration: remove all calls to `proteusCryptoboxMigrate`.

- Renamed `CoreCryptoContext.proteusDecrypt` to `CoreCryptoContext.proteusDecryptSafe(...)`.

  Affected platforms: Android

  It used to be the case that the Kotlin bindings hid the actual behavior of `proteusDecrypt` by adding a higher-level
  behavior, trading away some efficiency for ease-of-use. With this change, we have exposed the low-level behavior of
  `proteusDecrypt`, enabling for more efficient uses when decrypting many proteus messages at once. The old higher-level
  behavior of `proteusDecrypt` is now exposed as `proteusDecryptSafe`.

  Migration: replace all calls to `proteusDecrypt` with calls to `proteusDecryptSafe`.

- Eliminated wrapper `class E2EIEnrollment` in favor of generated `class E2eiEnrollment`.

  Affected platforms: Android

  We've brought the uniffi-generated code to very near parity with the older high-level bindings. The following breaking
  changes were necessary to eliminate the old binding class:

  **Name changes:**

  These methods have had their names changed. To migrate, simply rename all calls to these functions.

  - `accountResponse` -> `newAccountResponse`
  - `authzResponse` -> `newAuthzResponse`
  - `dpopChallengeResponse` -> `newDpopChallengeResponse`
  - `contextOidcChallengeResponse` -> `newOidcChallengeResponse`

- Eliminated (hand-written) wrapper `class CoreCryptoContext` in favor of (uniffi-generated) `class CoreCryptoContext`.

  Affected platforms: Android

  We've brought the uniffi-generated code to very near parity with the older high-level bindings. The following breaking
  changes were necessar to eliminate the old binding class:

  **Name changes:**

  These methods have had their names changed. To migrate, simply rename all calls to these functions.

  - `getPublicKey` -> `clientPublicKey`
  - `generateKeyPackages` -> `clientKeypackages`
  - `validKeyPackageCount` -> `clientValidKeypackagesCount`
  - `addMember` -> `addClientsToConversation`
  - `removeMember` -> `removeClientsFromConversation`
  - `members` -> `getClientIds`
  - `deriveAvsSecret` -> `exportSecretKey`
  - `proteusGetLocalFingerprint` -> `proteusFingerprint`
  - `proteusGetRemoteFingerprint` -> `proteusFingerprintRemote`
  - `proteusGetPrekeyFingerprint` -> `proteusFingerprintPrekeyBundle`
  - `proteusDoesSessionExist` -> `proteusSessionExists`
  - `proteusCreateSession` -> `proteusSessionFromPrekey`
  - `proteusDeleteSession` -> `proteusSessionDelete`

  **Parameter order changes:**

  These methods have had the order of their parameters changed. To migrate, either name the arguments in the caller or
  reorder the parameters appropriately.

  - `generateKeyPackages` / `clientKeypackages`: `amount` is now the final parameter, not the first
  - `joinByExternalCommit`: `credentialType` and `configuration` have swapped positions
  - `e2eiNewEnrollment`: `team` now appears after `handle` and before `expirySec`
  - `e2eiNewActivationEnrollment`: `team` now appears after `handle` and before `expirySec`
  - `e2eiNewRotateEnrollment`: new param order: `(displayName, handle, team, expirySec, ciphersuite)`
  - `proteusCreateSession` / `proteusSessionFromPrekey`: params swapped
  - `proteusDecrypt`: params swapped
  - `proteusEncrypt`: params swapped

  **Other Parameter changes:**

  These methods have had the set of their parameters changed. To migrate, see instructions for each changed method.

  - `createConversation`: accepts `(ConversationId, CredentialType, ConversationConfiguration)`. Conversation
    configuration must be constructed externally.

  **Removed Methods:**

  These methods no longer exist.

  - `proteusNewPrekeys`: similar to `from.until(from + count).map { cc.proteusNewPrekey(it.toUShort()) }`
  - `proteusNewLastPrekey`: similar to `cc.proteusLastResortPrekey()`
  - `proteusEncryptWithPreKey`: similar to:
    ```kotlin
    cc.proteusSessionFromPrekey(sessionId, preKey)
    val encryptedMessage = cc.proteusEncrypt(sessionId, message)
    cc.proteusSessionSave(sessionId)
    return encryptedMessage
    ```

- Stopped duplicating generated code in kotlin bindings.

  Affected platforms: Android

  Hand-written wrappers have largely been removed. The following items have been renamed:

  - `Ciphersuites.DEFAULT` -> `CIPHERSUITES_DEFAULT`
  - `Ciphersuite.DEFAULT` -> `CIPHERSUITE_DEFAULT`
  - `CredentialType.Basic` -> `CredentialType.BASIC`
  - `MLSGroupId` -> `ConversationId`
  - `MLSKeyPackage` -> `KeyPackage`
  - `DeviceStatus.Valid` -> `DeviceStatus.VALID`
  - `DeviceStatus.Expired` -> `DeviceStatus.EXPIRED`
  - `DeviceStatus.Revoked` -> `DeviceStatus.REVOKED`
  - `E2eiConversationState.Verified` -> `E2eiConversationState.VERIFIED`
  - `E2eiConversationState.NotVerified` -> `E2eiConversationState.NOT_VERIFIED`
  - `E2eiConversationState.NotEnabled` -> `E2eiConversationState.NOT_ENABLED`

- Changed exposed error type structures

  Affected platforms: iOS

  Migration

  - When pattern-matching the affected error types, add argument labels
  - When accessing inner error values, add field names

#### Features

- In our Swift bindings we are now protecting against concurrent access from multiple core crypto instances.
- In the decode tool we add support for listing members or identities present in a group info.

## CoreCrypto 8

### v8.0.3 - 2025-08-12

This is only relevant for Kotlin.

Fixes page size alignment for all supported linkers.

Adds `ClientId.copyBytes()`.

Adds `ClientId.toString()`.

Changes `ClientId.value` from `ByteArray` to the generated FFI type `com.wire.crypto.uniffi.ClientId`

### v8.0.2 - 2025-07-23

This is only relevant for Kotlin.

Adds `MLSKeyPackage.copyBytes()`.

### v8.0.1 - 2025-07-23

This release is relevant only for Kotlin. It adds several pseudo-constructors and accessors for newtypes around byte
vectors.

For other platforms, no relevant changes are included.

### v8.0.0 - 2025-07-17

This release contains the complete API necessary for history sharing in conversations. We've improved the generated
types in bindings to be more typesafe, and we've added the feature to rotate the key used for the core crypto database.

#### Breaking changes

- Removed `canClose()`, and `isLocked()`.

  Affected platforms: Web

  Migration: Only needed if you were relying on the output of `canClose()` before calling `close()`:

  Call `close()` directly. Instead of handling the `false` case of `canClose()`, catch the error that `close()` may
  throw: `Cannot close as multiple strong refs exist`, then try again.

  The behavior of `close()` was adjusted, so that it waits for any running transaction to finish, instead of throwing an
  error.

- Removed `mlsInitWithClientId`, `mlsGenerateKeypairs`, `e2eiDumpPKIEnv`, `deleteKeypackages`, `getCredentialInUse`

  Affected platforms: Web, Android, iOS

  Migration: not needed, no client is using these functions.

- Changed the location of the Wasm bytecode file

  Affected platforms: Web

  The Wasm bytecode file, `core-crypto-ffi_bg.wasm`, has been moved to a subdirectory named `autogenerated`. While this
  is an internal change and should normally not be breaking, in reality it may break the Web client, which assumes the
  location of that internal file.

  Migration: update relevant paths in the Web client to point to the new location, under `autogenerated`, including in
  any calls to `initWasmModule`.

- Added a parameter `refreshToken` to `newOidcChallengeRequest`

  Affected platforms: Web

  This fixes an inconsistency between Web and other platforms.

  Migration: pass the refresh token received from the identity provider when calling `newOidcChallengeRequest`.

- Added a parameter `context` to `newOidcChallengeResponse`

  Affected platforms: Web

  Migration: pass the transaction context when calling `newOidcChallengeResponse`.

- Added `encryptedMessage` field to `CommitBundle`

  Affected platforms: Web, Android, iOS

  This field is used to bundle encrypted history secrets with a commit that adds a new history client.

  Migration: update any pattern-matching or other code that depends on the structure of `MlsCommitBundle` to include the
  new field. Also, make sure to update your implementation of the `MlsTransport` protocol/interface to include this
  field in the payload sent to the Delivery Service.

- `ClientId` is a newtype, not a bare byte array.

  Affected platforms: Web, Swift

  Migration: call `new ClientId(id)` to construct a `ClientId`, and `id.copyBytes()` to get a byte array out.

- `ClientId` wrapper accepts a byte array, not a string.

  Affected platforms: Android

  Migration: call `.toByteArray()` on the input.

- `Ciphersuite` is an exported public enum, not an integer

  Affected platforms: all

  Migration: use the relevant enum variant instead of an integer.

- `SecretKey`, `ExternalSenderKey`, `GroupInfo`, `ConversationId`, `KeyPackage`, `Welcome` are now newtypes

  Affected items:

  - `CoreCryptoContext.exportSecretKey` (aka `CoreCryptoContext.deriveAvsSecret`) now returns a `SecretKey`
  - (kotlin) `AvsSecret` newtype removed in favor of `SecretKey`
  - `CoreCryptoContext.getExternalSender` now returns an `ExternalSenderKey`
  - `ConversationConfiguration::external_senders` now accepts `ExternalSenderKey`s
  - `CoreCryptoContext.joinByExternalCommit` now accepts a `GroupInfo`
  - `GroupInfoBundle` now contains a `GroupInfo`
  - Many `CoreCryptoContext` methods now accept a `ConversationId` newtype instead of a byte array
  - `HistoryObserver` and `EpochObserver` now produce `ConversationId` instances instead of byte arrays
  - `CoreCryptoContext.clientKeypackages` now produces `KeyPackage`s
  - `CoreCryptoContext.addClientsToConversation` now accepts `KeyPackage`s
  - `CommitBundle` now might contain a `Welcome`
  - `CoreCryptoContext.processWelcomeMessage` now accepts a `Welcome`

  Affected platforms: all

  Migration: call `.copyBytes()` on the newtype to get access to the raw byte vector. To construct the newtype from a
  byte array, just use the appropriate constructor.

  In the past, Android (but only Android) had newtypes in these instances; other clients needed to work with a raw byte
  vector. We've decided to expand the use of newtypes around byte vectors in the FFI interface. This has several
  benefits:

  - Increased consistency between client FFI libraries
  - Reduced thickness of the high-level FFI wrappers
  - In some cases, we can avoid bidirectional data transfers across the FFI boundary, and just move pointers around
    instead.

- Removed `PlaintextMessage`, `MlsMessage` and `SignaturePublicKey` newtypes in favor of `ByteArray`

  Affected platforms: Android

  The Message newtypes were only used in `CoreCryptoContext.encryptMessage` and `CoreCryptoContext.decryptMessage`.
  `SignaturePublicKey` was used only for the return value of `fun getPublicKey`. The only usage we found was an
  immediate access of the byte vector.

  These types appear to provide no type safety benefits, instead only adding a bit of friction.

#### Features

- Support Android environments with 16k page size
- Added a module-level function `updateDatabaseKey`, to update the key of an existing CoreCrypto database
- Support for history sharing which can be enabled by calling `enableHistorySharing()` and disabled again by calling
  `disableHistorySharing()`.

## CoreCrypto 7

### v7.0.2 - 2025-07-07

Upgrade OpenMLS to fix a bug where the ratchet tree would sometimes become corrupt leading to broken MLS groups.

#### Bug Fixes

- update openmls [WPB-18569] (7ca7ba7)

### v7.0.1 - 2025-06-02

#### Bug Fixes

- initWasm was being called with the wrong property field. (ca1706d)
- allow registering epoch observer before calling mls_init (3f0605a)

### v7.0.0 - 2025-05-21

#### Breaking changes

The typescript bindings no longer implicitly load the wasm module when importing the core crypto module. To replace this
behaviour the `async initWasmModule()` function has been added, which must be called before any other core crypto
function.

#### Features

- remove top level await and expose async init method instead (ce6e566)
- expose `historyClient` constructor to swift (22d98de)
- expose `historyClient` constructor to kotlin (b16839d)
- expose `historyClient` constructor to wasm (3c2531a)
- expose `history_client` constructor publicly (c24fcc3)
- restore history secrets (5643e87)
- add `fn history_client(HistorySecret) -> CoreCrypto` (8b7b7d4)
- add `fn generate_history_secret` (a998dec)

#### Bug Fixes

- crypto-ffi: fix naming and attributes of WelcomeBundle fields on Wasm (1b2e88b)
- prevent cancellations during transactions (Kotlin) (75217d5)
- prevent cancellations during transactions (Kotlin) (ae621b7)

## CoreCrypto 6

### v6.0.1 - 2025-05-07

#### Bug Fixes

- swift publishing CI action (d1030e1)

### v6.0.0 - 2025-05-07

- Changed the core crypto database key format, to enable validation of the same and ensure consistency between platforms
- Added a function for each platform to migrate from the old to the new key type
- Several more bug fixes, including prevention of the _pending commit_ error

#### Breaking changes

- Changed the core crypto database key format

  Affected platforms: Web, Android, iOS

  Migration: before instantiating this version of core crypto for the first time, call `migrateDatabaseKeyTypeToBytes()`
  with the appropiate arguments (old key and your new key) _exactly once_. Then, instantiate core crypto with the new
  key.

  Note: Make sure the new key is not based on a string, and provide full 256 bits of entropy.

  Note: Instantiating this version of core crypto will fail before you call the migration function.

### v5.4.0 - 2025-05-14

Kotlin bindings only: transactions are now
[`NonCancellable`](https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines/-non-cancellable/),
as [required by Uniffi](https://mozilla.github.io/uniffi-rs/latest/futures.html#cancelling-async-code). This prevents a
category of bug where Kotlin thinks a transaction has been cancelled, while Rust thinks it is still running.

### v5.3.0- 2025-04-29

#### Bug Fixes

- re-throw inner error which cancelled the transaction (Swift) (0c282b2)

### v5.2.0 - 2025-04-15

#### Bug Fixes

- add registerEpochObserver to CoreCryptoProtocol (eadf388)
- create an interface for `ConversationConfiguration` (b1e82bf)
- swift publishing failing due to not running on latest macos runner (dcc1890)

### v5.1.0 - 2025-04-03

#### Bug Fixes

- broken swift bindings by publishing uniffi framework separately (2b950cc)
- don't refer to the internal uniffi EpochObserver type in the public API (7833300)
- re-expose proteus_reload_session which removed by mistake (36f2b87)

### v5.0.0 - 2025-03-21

New Swift bindings which are more ergonomic and allows for better testing by exposing the transaction context as a
protocol.

New API for observing epoch changes through a callback API: `registerEpochObserver`. After adopting this API clients can
remove their own epoch observers.

#### Breaking changes

- New Swift bindings are replacing the old Swift bindings.

## CoreCrypto 4

### v4.2.3 - 2025-03-14

- fix android publishing to maven central

### v4.2.2 - 2025-03-14

- fix publishing to maven central

### v4.2.1 - 2025-03-14

- expose `proteusCryptoboxMigrate()` [WPB-16549] (682b9fe)

### v4.2.0 - 2025-02-28

- The Android release once again bundles API docs.
- The Kotlin bindings have received several API fixes in particular:
  - AcmeChallenge was missing the target property.
  - proteusGetPrekeyFingerprint was missing.
- The Typescript bindings now correctly expose WireIdentity and X509Identity.
- The code base has migrated to Rust 2024 edition.

### v4.1.0 - 2025-02-07

- Add the capability to handle the case where a proposal-referencing commit arrives before the proposals it references.

#### (Semi-) Breaking changes

- For the case mentioned above, the corresponding error type `BufferedCommit` has been added.
  - Depending on the error model, this can be a breaking change.

### v4.0.1 - 2025-02-05

- support entity derive for tables with hex ids (0bd3676)

### v4.0.0 - 2025-01-28

- All errors crossing the FFI boundary are now logged.
- An iOS client has been added to internal interop tests, which means we now test the entire FFI stack on iOS.
- A new interface for MLS transport has been added, allowing for a much simpler and more robust CoreCrypto API.
- Removal of a number of deprecated and unnecessary functions and types.
- Completely reworked internal error handling, to allow for more precise errors.
- A number of improvements to Kotlin and Javascript bindings, making the bindings more consistent.
- The `decode` tool gained support for decoding MLS messages.

#### Breaking changes

- Deprecated functions on the `CoreCrypto` type that were automatically creating transactions have been removed.

  Affected platforms: Web, Android, iOS

  Migration: replace calls to functions on `CoreCrypto` with calls to corresponding functions on `CoreCryptoContext`,
  which is created when you explicitly create a transaction. Transactions have to be explicitly created now.

- The low-level uniffi-generated Kotlin bindings code is no longer publicly available. It should never have been used in
  application code directly.

  Affected platforms: Android

  Migration: make sure to use the Kotlin high-level API only.

- The Wasm bytecode generated by `wasm-bindgen` is now imported directly when importing the `corecrypto` module. This
  makes sure that the Wasm module is immediately initialised, without any additional steps. There is no need for the
  client app to know or handle the path to Wasm bytecode file.

  Additionally, it is now possible to use the same CoreCrypto module in both browser and non-browser contexts.

  Affected platforms: Web

  Migration: drop any references to `core-crypto-ffi_bg.wasm` and do not set the `wasmFilePath` argument to the
  `CoreCrypto.init` function -- it is no longer used. Additionally, make sure there is no special handling or separate
  hosting of the Wasm bytecode file. CoreCrypto release artifacts should be used without any changes.

- Validation callbacks, as well as related error variants, have been removed.

  Affected platforms: Web, Android, iOS

  Migration: remove all implementations of `authorize`, `userAuthorize` and `clientIsExistingGroupUser`, as well as
  calls to `CoreCrypto.setCallbacks`.

- The `MlsTransport` interface has been added. This is another milestone in the effort to simplify the public API and
  make it more robust.

  All client applications have to provide an implementation of the new interface, which comprises only two functions,
  `sendMessage` and `sendCommitBundle`.

  Affected platforms: Web, Android, iOS

  Migration: implement the `MlsTransport` interface and call `CoreCrypto.provideTransport` to make CoreCrypto use your
  implementation.

- Functions `CoreCrypto.wipe` and `CoreCrypto.unload` have been removed. They were not providing any value.

  Affected platforms: Web, Android, iOS

  Migration: drop calls to `wipe` and `unload`. Client applications wishing to make their keys and conversations
  inaccessible should remove the CoreCrypto database explicitly.

- The function `CoreCrypto.proteusLastErrorCode` has been removed. We now have Proteus error codes attached to errors
  that are emitted by CoreCrypto.

  Affected platforms: Web, Android, iOS

  Migration: drop calls to `proteusLastErrorCode` and instead check the returned error object.

- The functions `CoreCrypto.buildMetadata` and `CoreCrypto.version` have been moved to the module level. It is no longer
  required to create a `CoreCrypto` instance to call them.

  Affected platforms: Web

  Migration: use module-level `buildMetadata` and `version` functions.

- Several changes have been made to the E2EI API.

  The function `CoreCrypto.e2eiRotateAll` has been removed. Client applications should instead go over each conversation
  individually and call `CoreCrypto.e2eiRotate`.

  Two new functions have been added, `CoreCrypto.saveX509Credential` and `CoreCrypto.deleteStaleKeyPackages`. The former
  should be used after getting a new X509 credential, while the latter should be called after generating keypackages for
  the new credential and replacing the stale ones in the backend.

  Affected platforms: Web, Android, iOS

  Migration: replace calls to `e2eiRotateAll` with iterations over conversations, calling `e2eiRotate` on every
  conversation and checking for errors. Use `saveX509Credential` and `deleteStaleKeyPackages` as appropriate (more
  details in API documentation).

- The proposal API has been removed, simplifying the public API a great deal. This includes functions like
  `newProposal`, `newExternalProposal`, `clearPendingProposal`, `joinConversation` etc.

  Affected platforms: Web, Android, iOS

  Migration: drop all calls to removed functions as they are no longer necessary with the new MLS transport interface.

## CoreCrypto 3

### v3.1.1 - 2025-04-15

- This release bumps the version of rusty-jwt-tools to 0.13.0, which includes additional end-to-end identity tests and
  test markers relevant to Bund.

### v3.1.0 - 2025-02-12

- Add a test case mimicking a real life bug ([WPB-15810]), demonstrating that in some cases it was possible to generate
  errors by swapping the ordering of two messages.

- Add a new layer of buffering to handle that situation.

  > [!NOTE]
  > Decrypting a message can now potentially return a `MlsError::Other` variant with the message
  >
  > > Incoming message is a commit for which we have not yet received all the proposals. Buffering until all proposals
  > > have arrived.
  >
  > Clients do not need to take any action in response to this message. This error simply indicates that the commit has
  > been buffered, and will be automatically unbuffered when possible.

  If the required proposal is never delivered, however, the client will eventually desync as the commit will never be
  processed. Clients should be on the lookout for this case and trigger their rejoin protocol in that event.

### v3.0.2 - 2025-01-31

- Fix a bug which could cause certain errors to generate spurious log lines of the form

  > Cannot build CoreCryptoError, falling back to standard Error! ctx: Incoming message is from an epoch too far in the
  > future to buffer.

### v3.0.1 - 2025-01-27

- Emit info log with context when buffering, restoring, or clearing buffered messages

### v3.0.0 - 2024-12-11

- Fix the 'transaction in progress' error when there was an attempt to perform multiple transactions in parallel. This
  will no longer throw an error, instead the transactions will be queued and performed serially one after another.

#### Breaking changes

- Added the missing MLS error case OrphanWelcome.

## CoreCrypto 2

### v2.0.0 - 2024-12-02

- The number of public errors has been reduced and simplified. It's no longer necessary to use the
  `proteus_last_error_code` function, since thrown error should contain all the information.
- The logger callback now includes an additional context parameter which contains additional context for a log event in
  the form of a JSON Object string.
- It's now possible to change the logger and log level at runtime (see `setLogLevel` and `setLogger`).

#### Breaking changes

- Dropped support for `i686-linux-android` target.
- `CoreCryptoLogger` takes an additional `context` parameter.
- `CoreCryptoError` and its child errors have been refactored to reduce the amount of error we expose and provide
  explicit errors for Proteus errors. The errors we have removed will appear under the `Other` case.
  ```
  enum ProteusError {
      SessionNotFound,
      DuplicateMessage,
      RemoteIdentityChanged,
      Other(Int),
  }

  pub enum MlsError {
      ConversationAlreadyExists,
      DuplicateMessage,
      BufferedFutureMessage,
      WrongEpoch,
      MessageEpochTooOld,
      SelfCommitIgnored,
      UnmergedPendingGroup,
      StaleProposal,
      StaleCommit,
      Other(String)
  }
  ```
