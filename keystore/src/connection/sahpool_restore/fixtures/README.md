# CoreCrypto 12 pool fixtures

CoreCrypto 12 keeps browser databases in an OPFS pool, `core-crypto-sahpool/.opaque/`, under random file names. Each
pool file starts with a 4096-byte header: the name of the database file it holds, NUL-padded to 512 bytes, then four
bytes of SQLite open flags, big-endian. SQLite's data follows the header. A file whose name is empty is a free slot. The
format belongs to `sqlite-wasm-vfs`, not to us, so the tests read files that pool actually wrote rather than files built
from our reading of it.

## `sahpool-cc12.json`

A dump of the pool files that a CoreCrypto 12 keystore wrote for one database, plus the free slots next to them. The
database was opened through `Database::open`, so it carries the full migrated schema and is encrypted with the key in
the file. It has one extra table, `sahpool_fixture_probe`, with two rows: the first is checkpointed into the main file,
the second exists only in the WAL. The database was closed without its usual checkpoint, so a restore that ignores the
WAL loses the second row.

The file records the database name, the key as hex, the probe rows in order, and each pool file's random name, header
name, and complete contents as hex, header included.

The generator is `generate-sahpool-cc12.rs`. It panics only after checking that the WAL holds frames and that CoreCrypto
12 still reads both rows back from the pool.

## Regenerating

The generator does not compile here. It uses the internals of CoreCrypto 12's `os_unknown` module, and only builds in a
checkout of a commit that has the pool.

1. `git worktree add /tmp/cc-12 <commit>`

1. Copy the generator into the worktree as `keystore/src/connection/os_unknown/fixture_gen.rs`, dropping the leading
   comment, and declare it at the end of `keystore/src/connection/os_unknown.rs`:

   ```rust
   #[cfg(test)]
   mod fixture_gen;
   ```

1. `wasm-pack test --headless --chrome -- ./keystore --locked --lib -- fixture_gen`

1. The test fails on purpose, with the fixture JSON between `FIXTURE_BEGIN` and `FIXTURE_END` in its panic message. Copy
   that JSON here, removing the indentation the test harness adds to every line.
