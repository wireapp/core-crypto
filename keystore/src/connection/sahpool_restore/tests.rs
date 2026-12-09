//! Opening a database that CoreCrypto 12 moved into its OPFS pool.
//!
//! The pool files come from `fixtures/sahpool-cc12.json`, which CoreCrypto 12 itself wrote. Each test plants them
//! under a database name of its own, by rewriting the name in each file's header, and gives them fresh random file
//! names. Nothing else about them changes.

use std::sync::Arc;

use rand::distr::{Alphanumeric, SampleString as _};
use rusqlite::config::DbConfig;
use serde::Deserialize;
use wasm_bindgen::{JsCast as _, JsValue, prelude::wasm_bindgen};

use crate::{
    DatabaseKey,
    connection::{Database, SqliteGuard},
};

/// Where CoreCrypto 12 keeps its pool files, relative to the OPFS root.
const POOL_FILES: &str = "core-crypto-sahpool/.opaque";
/// Where CoreCrypto 11 keeps its databases, relative to the OPFS root.
const LEGACY_DIRECTORY: &str = "core-crypto";
/// Each pool file starts with the name it holds, NUL-padded to this many bytes.
const HEADER_NAME_SIZE: usize = 512;
/// A WAL file's own header. Anything past it is a frame.
const WAL_HEADER_SIZE: usize = 32;
/// What SQLite appends to a database's name for its WAL and rollback journal, after the empty suffix of the database.
const FILE_SUFFIXES: [&str; 3] = ["", "-wal", "-journal"];

#[wasm_bindgen(inline_js = r#"
async function directory(path, create) {
    let directory = await navigator.storage.getDirectory();
    for (const part of path.split("/")) {
        directory = await directory.getDirectoryHandle(part, { create });
    }
    return directory;
}

async function contents(handle) {
    return new Uint8Array(await (await handle.getFile()).arrayBuffer());
}

export async function writeFile(path, name, bytes) {
    const file = await (await directory(path, true)).getFileHandle(name, { create: true });
    const writable = await file.createWritable();
    await writable.write(bytes);
    await writable.close();
}

export async function readFile(path, name) {
    try {
        return await contents(await (await directory(path, false)).getFileHandle(name));
    } catch (error) {
        if (error.name === "NotFoundError") return undefined;
        throw error;
    }
}

export async function readFiles(path) {
    let parent;
    try {
        parent = await directory(path, false);
    } catch (error) {
        if (error.name === "NotFoundError") return [];
        throw error;
    }
    const files = [];
    for await (const [name, handle] of parent.entries()) {
        if (handle.kind === "file") files.push([name, await contents(handle)]);
    }
    return files;
}
"#)]
extern "C" {
    #[wasm_bindgen(js_name = writeFile, catch)]
    async fn write_file(path: &str, name: &str, bytes: &[u8]) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = readFile, catch)]
    async fn read_file(path: &str, name: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = readFiles, catch)]
    async fn read_files(path: &str) -> Result<JsValue, JsValue>;
}

#[derive(Deserialize)]
struct Fixture {
    database_name: String,
    database_key: String,
    rows: Vec<String>,
    files: Vec<FixtureFile>,
}

#[derive(Deserialize)]
struct FixtureFile {
    header_name: String,
    contents: String,
}

impl Fixture {
    fn load() -> Self {
        serde_json::from_str(include_str!("fixtures/sahpool-cc12.json")).expect("the fixture parses")
    }

    fn key(&self) -> DatabaseKey {
        DatabaseKey::try_from(hex::decode(&self.database_key).unwrap().as_slice()).unwrap()
    }

    /// Plant the fixture's pool files for `name`, those whose suffix `planted` accepts, and every free slot.
    ///
    /// Returns the files planted for `name`, sorted, as [`pool_files_of`] would return them.
    async fn plant(&self, name: &str, planted: impl Fn(&str) -> bool) -> Vec<(String, Vec<u8>)> {
        let mut files = Vec::new();
        for file in &self.files {
            let mut contents = hex::decode(&file.contents).unwrap();
            let file_name = Alphanumeric.sample_string(&mut rand::rng(), 32);
            if !file.header_name.is_empty() {
                let suffix = file
                    .header_name
                    .strip_prefix(&self.database_name)
                    .expect("every named pool file belongs to the fixture database");
                if !planted(suffix) {
                    continue;
                }
                let header_name = format!("{name}{suffix}");
                contents[..HEADER_NAME_SIZE].fill(0);
                contents[..header_name.len()].copy_from_slice(header_name.as_bytes());
                files.push((file_name.clone(), contents.clone()));
            }
            write_file(POOL_FILES, &file_name, &contents)
                .await
                .expect("planting a pool file");
        }
        files.sort();
        files
    }
}

fn unique_name() -> String {
    format!(
        "sahpool-restore.{}.test",
        Alphanumeric.sample_string(&mut rand::rng(), 12)
    )
}

fn header_name(contents: &[u8]) -> &[u8] {
    let name = &contents[..HEADER_NAME_SIZE.min(contents.len())];
    let end = name.iter().position(|&byte| byte == 0).unwrap_or(name.len());
    &name[..end]
}

/// Every pool file that holds `name`, its WAL, or its rollback journal, as `(file name, contents)`, sorted.
async fn pool_files_of(name: &str) -> Vec<(String, Vec<u8>)> {
    let entries: js_sys::Array = read_files(POOL_FILES).await.expect("listing the pool").unchecked_into();
    let mut files = entries
        .iter()
        .map(|entry| {
            let entry: js_sys::Array = entry.unchecked_into();
            let file_name = entry.get(0).as_string().unwrap();
            let contents = entry.get(1).unchecked_into::<js_sys::Uint8Array>().to_vec();
            (file_name, contents)
        })
        .filter(|(_, contents)| {
            FILE_SUFFIXES
                .iter()
                .any(|suffix| header_name(contents) == format!("{name}{suffix}").as_bytes())
        })
        .collect::<Vec<_>>();
    files.sort();
    files
}

/// The header names of [`pool_files_of`].
async fn pool_names_of(name: &str) -> Vec<String> {
    pool_files_of(name)
        .await
        .iter()
        .map(|(_, contents)| String::from_utf8_lossy(header_name(contents)).into_owned())
        .collect()
}

/// The contents of a file at CoreCrypto 11's location, if it exists.
async fn legacy_file(name: &str) -> Option<Vec<u8>> {
    let contents = read_file(LEGACY_DIRECTORY, name).await.expect("reading a legacy file");
    (!contents.is_undefined()).then(|| contents.unchecked_into::<js_sys::Uint8Array>().to_vec())
}

async fn probe_rows(db: &Database) -> Result<Vec<String>, String> {
    let conn = db.raw_conn().await;
    let _sqlite = SqliteGuard::lock();
    let mut statement = conn
        .prepare("SELECT value FROM sahpool_fixture_probe ORDER BY rowid")
        .map_err(|error| error.to_string())?;
    statement
        .query_map([], |row| row.get(0))
        .and_then(|rows| rows.collect())
        .map_err(|error| error.to_string())
}

/// Create a database at CoreCrypto 11's location with the fixture's probe table and its own rows.
///
/// If `stale_wal` is set, the last row is left in a WAL file, which stays behind after the database is closed.
async fn create_legacy_database(name: &str, key: &DatabaseKey, rows: &[&str], stale_wal: bool) {
    let db = Database::open(name, key).await.expect("creating a legacy database");
    {
        let conn = db.raw_conn().await;
        let _sqlite = SqliteGuard::lock();
        conn.execute_batch("CREATE TABLE sahpool_fixture_probe(value TEXT NOT NULL)")
            .unwrap();
        let (last, rest) = rows.split_last().unwrap();
        for row in rest {
            conn.execute("INSERT INTO sahpool_fixture_probe VALUES (?1)", [row])
                .unwrap();
        }
        if stale_wal {
            let busy: i64 = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .unwrap();
            assert_eq!(busy, 0, "the checkpoint must complete");
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
                .unwrap();
        }
        conn.execute("INSERT INTO sahpool_fixture_probe VALUES (?1)", [last])
            .unwrap();
    }
    close(db).await;
    if stale_wal {
        let wal = legacy_file(&format!("{name}-wal")).await;
        assert!(
            wal.is_some_and(|wal| wal.len() > WAL_HEADER_SIZE),
            "the legacy database must leave a WAL with frames behind"
        );
    }
}

async fn close(db: Arc<Database>) {
    Arc::into_inner(db)
        .expect("no other reference to the database")
        .close()
        .await
        .expect("closing the database");
}

async fn wipe(db: Arc<Database>) {
    Arc::into_inner(db)
        .expect("no other reference to the database")
        .wipe()
        .await
        .expect("wiping the database");
}

/// Opening a database that only the pool has moves it back to CoreCrypto 11's location, including what was only in
/// its WAL, and leaves nothing of it in the pool.
#[core_crypto_macros::jspi_wasm_bindgen_test]
async fn open_moves_a_pool_database_back_including_its_wal() {
    let fixture = Fixture::load();
    let name = unique_name();
    fixture.plant(&name, |_| true).await;

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("opening the pool database");
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows.clone()));
    close(db).await;

    assert_eq!(
        pool_names_of(&name).await,
        Vec::<String>::new(),
        "the pool must no longer hold the database"
    );
    assert!(
        legacy_file(&name).await.is_some(),
        "the database must be at CoreCrypto 11's location"
    );

    // With the pool empty, this can only read the moved database.
    let db = Database::open(&name, &fixture.key())
        .await
        .expect("reopening the moved database");
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows.clone()));
    wipe(db).await;
}

/// When both the pool and CoreCrypto 11's location have the database, the pool's copy is the one that is opened.
///
/// CoreCrypto 12 moves a database into the pool and then deletes the legacy files. If that deletion fails, it carries
/// on with the pool's copy, so the legacy files are older than it. The same state arises if moving the database back
/// is interrupted after the legacy files were written, and then the two copies are equal. The stale legacy database
/// here also leaves a WAL behind, which the pool's WAL replaces.
#[core_crypto_macros::jspi_wasm_bindgen_test]
async fn pool_database_wins_over_stale_legacy_files() {
    let fixture = Fixture::load();
    let name = unique_name();
    create_legacy_database(
        &name,
        &fixture.key(),
        &["stale, in the main file", "stale, only in the WAL"],
        true,
    )
    .await;
    fixture.plant(&name, |_| true).await;

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("opening the pool database");
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows.clone()));
    close(db).await;

    assert_eq!(
        pool_names_of(&name).await,
        Vec::<String>::new(),
        "the pool must no longer hold the database"
    );

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("reopening the moved database");
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows.clone()));
    wipe(db).await;
}

/// Opening a pool database with the wrong key fails, and loses nothing: opening it with the right key afterwards works.
#[core_crypto_macros::jspi_wasm_bindgen_test]
async fn wrong_key_fails_and_loses_nothing() {
    let fixture = Fixture::load();
    let name = unique_name();
    fixture.plant(&name, |_| true).await;

    let result = Database::open(&name, &DatabaseKey::generate()).await;
    assert!(result.is_err(), "opening with the wrong key must fail");

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("opening with the right key");
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows.clone()));
    wipe(db).await;
}

/// When the pool has the database without a WAL, a WAL at CoreCrypto 11's location isn't applied to it.
///
/// CoreCrypto 12 checkpoints and deletes the WAL when it closes a database, so this is how the pool usually holds a
/// database. A WAL at CoreCrypto 11's location then belongs to an older copy.
#[core_crypto_macros::jspi_wasm_bindgen_test]
async fn pool_database_without_wal_ignores_stale_legacy_wal() {
    let fixture = Fixture::load();
    let name = unique_name();
    create_legacy_database(
        &name,
        &fixture.key(),
        &["stale, in the main file", "stale, only in the WAL"],
        true,
    )
    .await;
    fixture.plant(&name, str::is_empty).await;

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("opening the pool database");
    // Without its WAL, the pool's database has only the row checkpointed into it.
    assert_eq!(probe_rows(&db).await, Ok(fixture.rows[..1].to_vec()));
    wipe(db).await;
}

/// A WAL left in the pool without its database is removed, and the database at CoreCrypto 11's location is kept.
///
/// This is what an interruption leaves behind if moving a database back removes the pool's database file before its
/// WAL. The legacy database is then complete. Upgrading again would move it into the pool next to the orphaned WAL,
/// and SQLite would apply that WAL's old pages to it.
#[core_crypto_macros::jspi_wasm_bindgen_test]
async fn orphaned_pool_files_are_removed_and_the_legacy_database_kept() {
    let fixture = Fixture::load();
    let name = unique_name();
    let legacy_rows = ["at CoreCrypto 11's location"];
    create_legacy_database(&name, &fixture.key(), &legacy_rows, false).await;
    let planted = fixture.plant(&name, |suffix| suffix == "-wal").await;
    assert_eq!(planted.len(), 1, "the fixture has a WAL");

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("opening the legacy database");
    assert_eq!(probe_rows(&db).await, Ok(legacy_rows.map(String::from).to_vec()));
    close(db).await;

    assert_eq!(
        pool_names_of(&name).await,
        Vec::<String>::new(),
        "the orphaned WAL must be gone from the pool"
    );

    let db = Database::open(&name, &fixture.key())
        .await
        .expect("reopening the legacy database");
    wipe(db).await;
}
