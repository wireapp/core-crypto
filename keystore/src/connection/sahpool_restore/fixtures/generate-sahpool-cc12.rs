// How `sahpool-cc12.json` was produced. Not compiled: this is a wasm-bindgen unit test written against the internals
// of the CoreCrypto 12 keystore, and only builds as a child module of `os_unknown` in a checkout of it. See README.md
// alongside for the procedure.

use std::sync::Arc;

use js_sys::{Array, Reflect};
use rusqlite::config::DbConfig;
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use web_sys::{
    FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemReadWriteOptions, FileSystemSyncAccessHandle,
    WorkerGlobalScope,
};

use crate::{Database, DatabaseKey};

const DATABASE_NAME: &str = "sahpool-fixture";
const DATABASE_KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// Committed to the main database file before the fixture is taken.
const IN_MAIN_FILE: &str = "checkpointed into the main file";
/// Left in the WAL: the database is closed without the usual checkpoint.
const ONLY_IN_WAL: &str = "only in the WAL";

/// Each pool file starts with the name it holds, NUL-padded to this many bytes.
const HEADER_NAME_SIZE: usize = 512;
/// SQLite's data starts here in every pool file.
const HEADER_SIZE: usize = 4096;
/// A WAL file's own header. Anything past it is a frame.
const WAL_HEADER_SIZE: usize = 32;

async fn opaque_directory() -> FileSystemDirectoryHandle {
    let scope: WorkerGlobalScope = js_sys::global().unchecked_into();
    let root: FileSystemDirectoryHandle = JsFuture::from(scope.navigator().storage().get_directory())
        .await
        .unwrap()
        .unchecked_into();
    let pool: FileSystemDirectoryHandle = JsFuture::from(root.get_directory_handle(super::POOL_DIRECTORY))
        .await
        .unwrap()
        .unchecked_into();
    JsFuture::from(pool.get_directory_handle(".opaque"))
        .await
        .unwrap()
        .unchecked_into()
}

async fn read(file: &FileSystemFileHandle) -> Vec<u8> {
    let handle: FileSystemSyncAccessHandle = JsFuture::from(file.create_sync_access_handle())
        .await
        .unwrap()
        .unchecked_into();
    let size = handle.get_size().unwrap() as usize;
    let mut bytes = vec![0; size];
    let options = FileSystemReadWriteOptions::new();
    options.set_at(0.0);
    let count = handle.read_with_u8_array_and_options(&mut bytes, &options).unwrap() as usize;
    handle.close();
    assert_eq!(count, size);
    bytes
}

/// The name a pool file's header holds, or an empty string for a free slot.
fn header_name(bytes: &[u8]) -> String {
    let name = &bytes[..HEADER_NAME_SIZE];
    let end = name.iter().position(|&byte| byte == 0).unwrap_or(name.len());
    String::from_utf8(name[..end].to_vec()).unwrap()
}

/// Every pool file that belongs to the fixture database or is free, as `(file name, header name, contents)`.
async fn dump_pool_files() -> Vec<(String, String, Vec<u8>)> {
    let iterator = opaque_directory().await.entries();
    let mut files = Vec::new();
    loop {
        let next = JsFuture::from(iterator.next().unwrap()).await.unwrap();
        if Reflect::get(&next, &JsValue::from_str("done")).unwrap().is_truthy() {
            break;
        }
        let entry: Array = Reflect::get(&next, &JsValue::from_str("value"))
            .unwrap()
            .unchecked_into();
        let file_name = entry.get(0).as_string().unwrap();
        let contents = read(&entry.get(1).unchecked_into()).await;
        let name = header_name(&contents);
        if name.is_empty() || name == DATABASE_NAME || name.starts_with(&format!("{DATABASE_NAME}-")) {
            files.push((file_name, name, contents));
        }
    }
    files.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
    files
}

async fn probe_rows(db: &Database) -> Vec<String> {
    let conn = db.conn().await;
    let mut statement = conn
        .prepare("SELECT value FROM sahpool_fixture_probe ORDER BY rowid")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[wasm_bindgen_test]
async fn generate() {
    let key = DatabaseKey::try_from(hex::decode(DATABASE_KEY_HEX).unwrap().as_slice()).unwrap();

    let db = Database::open(DATABASE_NAME, &key).await.unwrap();
    {
        let conn = db.conn().await;
        conn.execute_batch("CREATE TABLE sahpool_fixture_probe(value TEXT NOT NULL)")
            .unwrap();
        conn.execute("INSERT INTO sahpool_fixture_probe VALUES (?1)", [IN_MAIN_FILE])
            .unwrap();
        let busy: i64 = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy, 0, "the checkpoint must complete");
        conn.execute("INSERT INTO sahpool_fixture_probe VALUES (?1)", [ONLY_IN_WAL])
            .unwrap();
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
    }
    Arc::into_inner(db).unwrap().close().await.unwrap();

    // Pausing releases the pool's access handles, so the files can be read directly.
    let pool = super::pool().await.unwrap();
    pool.pause().unwrap();
    let files = dump_pool_files().await;
    pool.resume().await.unwrap();

    let wal = files
        .iter()
        .find(|(_, name, _)| *name == format!("{DATABASE_NAME}-wal"))
        .expect("the database must have a WAL in the pool");
    assert!(
        wal.2.len() > HEADER_SIZE + WAL_HEADER_SIZE,
        "the WAL must hold frames that weren't checkpointed"
    );

    // The pool still serves the database, with both rows.
    let db = Database::open(DATABASE_NAME, &key).await.unwrap();
    assert_eq!(probe_rows(&db).await, [IN_MAIN_FILE, ONLY_IN_WAL]);
    super::wipe(db).await;

    let fixture = serde_json::json!({
        "database_name": DATABASE_NAME,
        "database_key": DATABASE_KEY_HEX,
        "rows": [IN_MAIN_FILE, ONLY_IN_WAL],
        "files": files
            .iter()
            .map(|(file_name, name, contents)| serde_json::json!({
                "file_name": file_name,
                "header_name": name,
                "contents": hex::encode(contents),
            }))
            .collect::<Vec<_>>(),
    });
    panic!(
        "FIXTURE_BEGIN\n{}\nFIXTURE_END",
        serde_json::to_string_pretty(&fixture).unwrap()
    );
}
