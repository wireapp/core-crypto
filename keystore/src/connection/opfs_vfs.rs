//! A minimal SQLite VFS storing files in OPFS.
//!
//! OPFS synchronous access handles are only available in dedicated workers, so a small worker
//! (see `opfs_vfs.js`) owns them. SQLite stays on the calling thread: each VFS callback makes one
//! request to the worker and suspends through JSPI until the reply arrives.
//!
//! Consequently, all SQLite entry must happen from within a JSPI export, and must hold
//! `SqliteGuard` so that no other JSPI export enters SQLite while a callback is suspended.
//!
//! Locks are no-ops: we use `locking_mode=EXCLUSIVE` and one connection per database. Another tab
//! (or a second connection) cannot open a file whose access handle is held, and gets `SQLITE_BUSY`.

#![allow(deprecated)] // wasm-bindgen's JSPI API is experimental.

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
};

use async_lock::{Mutex, MutexGuard};
use js_sys::{
    Array, Promise, Reflect, Uint8Array,
    futures::{future_to_promise, jspi_block_on_promise},
};
use rsqlite_vfs::{
    AccessMode, DeviceCharacteristics, MemChunksFile, OpenOptions, OpenRequest, OpenedFile, OsCallback,
    SQLiteIoMethods, SQLiteVfs, SyncOptions, VfsError, VfsErrorCode, VfsFile, VfsResult, VfsStore,
};
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};

#[wasm_bindgen(module = "/src/connection/opfs_vfs.js")]
extern "C" {
    fn start(directory: &str) -> Promise;
    fn exists(name: &str) -> Promise;
    fn open(name: &str, create: bool) -> Promise;
    fn remove(name: &str) -> Promise;
    fn read(id: f64, offset: f64, length: f64) -> Promise;
    fn write(id: f64, offset: f64, bytes: Uint8Array) -> Promise;
    fn truncate(id: f64, length: f64) -> Promise;
    fn size(id: f64) -> Promise;
    fn flush(id: f64) -> Promise;
    fn close(id: f64) -> Promise;
    #[wasm_bindgen(js_name = scheduleCleanup)]
    fn schedule_cleanup(exports: &JsValue);
    fn abandon();
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = setTimeout)]
    fn set_timeout(handler: &JsValue, ms: i32) -> JsValue;
    #[wasm_bindgen(js_name = clearTimeout)]
    fn clear_timeout(id: &JsValue);
}

/// How long a VFS callback waits for the worker before failing with an I/O error.
const WORKER_TIMEOUT_MS: i32 = 2_000;

static SQLITE: Mutex<()> = Mutex::new(());

thread_local! {
    static CLEANUP: RefCell<VecDeque<Box<dyn FnOnce()>>> = RefCell::default();
    static TIMEOUT_GENERATION: Cell<u32> = const { Cell::new(0) };
}

pub(super) fn timeout_generation() -> u32 {
    TIMEOUT_GENERATION.get()
}

/// Exclusive entry to SQLite for this Wasm instance.
///
/// Hold this around one complete SQLite operation.
/// It is non-reentrant. Contended acquisition suspends, so it must happen within a JSPI export.
pub(crate) struct SqliteGuard {
    _guard: MutexGuard<'static, ()>,
}

impl SqliteGuard {
    pub(crate) fn lock() -> Self {
        let guard = SQLITE.try_lock().unwrap_or_else(|| {
            let slot = std::rc::Rc::new(RefCell::new(None));
            let result = slot.clone();
            jspi_block_on_promise(&future_to_promise(async move {
                *result.borrow_mut() = Some(SQLITE.lock().await);
                Ok(JsValue::UNDEFINED)
            }))
            .expect("SQLite entry requires a JSPI boundary");
            slot.take().expect("SQLite lock acquired")
        });
        // Pop before invoking: cleanup may suspend or enqueue more cleanup.
        while let Some(cleanup) = CLEANUP.with_borrow_mut(VecDeque::pop_front) {
            cleanup();
        }
        Self { _guard: guard }
    }
}

/// Defers SQLite cleanup from `Drop`, which may run outside of a JSPI export.
///
/// The cleanup runs under `SqliteGuard`, within the next JSPI entry. It must not acquire the guard itself.
pub(crate) fn defer(cleanup: impl FnOnce() + 'static) {
    CLEANUP.with_borrow_mut(|queue| queue.push_back(Box::new(cleanup)));
    schedule_cleanup(&wasm_bindgen::exports());
}

#[wasm_bindgen(jspi)]
#[expect(
    unreachable_pub,
    reason = "called through the Wasm exports object by `scheduleCleanup`"
)]
pub fn core_crypto_keystore_sqlite_cleanup() {
    let _sqlite = SqliteGuard::lock();
}

/// Blocks on a worker request through JSPI, converting failures to [`VfsError`].
///
/// Gives up after [`WORKER_TIMEOUT_MS`], so that a worker which never replies can't hang SQLite.
/// The abandoned request may still run in the worker, but its reply is ignored.
fn settle(promise: Promise, code: VfsErrorCode) -> VfsResult<JsValue> {
    let error = js_sys::Error::new("OPFS worker did not reply in time");
    error.set_name("TimeoutError");
    let timeout = JsValue::from(error);
    let mut timer = JsValue::UNDEFINED;
    let deadline = Promise::new(&mut |_resolve, reject| {
        timer = set_timeout(&reject.bind1(&JsValue::NULL, &timeout).into(), WORKER_TIMEOUT_MS);
    });
    let result = jspi_block_on_promise(&Promise::race(&Array::of2(&promise, &deadline)));
    clear_timeout(&timer);
    result.map_err(|value| {
        if value == timeout {
            TIMEOUT_GENERATION.set(TIMEOUT_GENERATION.get().wrapping_add(1));
            // Let the next request through.
            abandon();
        }
        let get = |key: &str| Reflect::get(&value, &key.into()).ok().and_then(|x| x.as_string());
        let name = get("name");
        let code = match name.as_deref() {
            Some("QuotaExceededError") => VfsErrorCode::Full,
            Some("NoModificationAllowedError") if code == VfsErrorCode::CantOpen => VfsErrorCode::Busy,
            Some("NotFoundError") if code == VfsErrorCode::IoDelete => VfsErrorCode::IoDeleteNoEntry,
            _ => code,
        };
        let message = get("message").unwrap_or_else(|| format!("{value:?}"));
        VfsError::new(
            code,
            format!("OPFS {}: {message}", name.as_deref().unwrap_or("error")).into(),
        )
    })
}

pub(super) enum WorkerFile {
    /// A file held open by the worker, by its id.
    Opfs(f64),
    /// An anonymous temporary file.
    Memory(MemChunksFile),
}

impl VfsFile for WorkerFile {
    fn device_characteristics(&self) -> DeviceCharacteristics {
        DeviceCharacteristics::UNDELETABLE_WHEN_OPEN
    }

    fn read(&mut self, buf: &mut [u8], offset: u64) -> VfsResult<usize> {
        let id = match self {
            Self::Opfs(id) => *id,
            Self::Memory(memory) => return memory.read(buf, offset),
        };
        let bytes = Uint8Array::new(&settle(
            read(id, offset as f64, buf.len() as f64),
            VfsErrorCode::IoRead,
        )?);
        // The worker reads at most `buf.len()` bytes.
        let count = bytes.length() as usize;
        bytes.copy_to(&mut buf[..count]);
        Ok(count)
    }

    fn write(&mut self, buf: &[u8], offset: u64) -> VfsResult<()> {
        match self {
            Self::Opfs(id) => settle(write(*id, offset as f64, Uint8Array::from(buf)), VfsErrorCode::IoWrite).map(drop),
            Self::Memory(memory) => memory.write(buf, offset),
        }
    }

    fn truncate(&mut self, size: u64) -> VfsResult<()> {
        match self {
            Self::Opfs(id) => settle(truncate(*id, size as f64), VfsErrorCode::IoTruncate).map(drop),
            Self::Memory(memory) => memory.truncate(size),
        }
    }

    fn sync(&mut self, _options: SyncOptions) -> VfsResult<()> {
        match self {
            Self::Opfs(id) => settle(flush(*id), VfsErrorCode::IoSync).map(drop),
            Self::Memory(_) => Ok(()),
        }
    }

    fn size(&self) -> VfsResult<u64> {
        let id = match self {
            Self::Opfs(id) => *id,
            Self::Memory(memory) => return memory.size(),
        };
        let size = settle(size(id), VfsErrorCode::IoStat)?;
        size.as_f64()
            .map(|size| size as u64)
            .ok_or_else(|| VfsError::new(VfsErrorCode::IoStat, "invalid OPFS file size".into()))
    }

    // No-op: the worker holds a sync access handle for every open file, and those are exclusive.
    fn lock(&mut self, _level: rsqlite_vfs::LockLevel) -> VfsResult<()> {
        Ok(())
    }

    // No-op for the same reason as `lock`.
    fn unlock(&mut self, _level: rsqlite_vfs::LockLevel) -> VfsResult<()> {
        Ok(())
    }

    // No other connection can have the file open, so none can hold a reserved lock.
    fn check_reserved_lock(&self) -> VfsResult<bool> {
        Ok(false)
    }
}

pub(super) struct Store;

impl VfsStore for Store {
    type File = WorkerFile;
    type AppData = Box<dyn OsCallback>;

    fn open_file(_: &Self::AppData, request: OpenRequest<'_>) -> VfsResult<OpenedFile<WorkerFile>> {
        let options = request.options;
        let file = match request.filename {
            Some(filename) => {
                let id = settle(open(filename.path(), options.create()), VfsErrorCode::CantOpen)?;
                WorkerFile::Opfs(id.as_f64().expect("worker returns a numeric file id"))
            }
            None => WorkerFile::Memory(MemChunksFile::default()),
        };
        Ok(OpenedFile {
            file,
            access: options.access(),
        })
    }

    fn close_file(data: &Self::AppData, name: Option<&str>, file: WorkerFile, options: OpenOptions) -> VfsResult<()> {
        if let WorkerFile::Opfs(id) = file {
            settle(close(id), VfsErrorCode::IoClose)?;
        }
        match name {
            Some(name) if options.delete_on_close() => Self::delete_file(data, name, false),
            _ => Ok(()),
        }
    }

    fn access(_: &Self::AppData, name: &str, _mode: AccessMode) -> VfsResult<bool> {
        contains(name)
    }

    fn full_pathname(_: &Self::AppData, name: &str) -> VfsResult<String> {
        Ok(name.to_owned())
    }

    fn delete_file(_: &Self::AppData, name: &str, _sync_dir: bool) -> VfsResult<()> {
        delete(name)
    }
}

pub(super) struct Io;

impl SQLiteIoMethods for Io {
    type Store = Store;
}

pub(super) struct Vfs;

impl SQLiteVfs<Io> for Vfs {
    type Os = dyn OsCallback;

    fn os(data: &Box<dyn OsCallback>) -> &Self::Os {
        &**data
    }
}

/// Starts the worker on the OPFS directory `name` and registers the VFS as `name`. Idempotent.
///
/// The caller must hold `SqliteGuard`.
pub(super) fn install(name: &str, os: impl OsCallback + 'static, _guard: &SqliteGuard) -> VfsResult<()> {
    let registration_error =
        |error: rsqlite_vfs::RegisterVfsError| VfsError::new(VfsErrorCode::CantOpen, error.to_string().into());
    // SAFETY: the registry lookup is serialized by the caller holding `SqliteGuard`.
    if unsafe { rsqlite_vfs::registered_vfs(name) }
        .map_err(registration_error)?
        .is_some()
    {
        return Ok(());
    }
    settle(start(name), VfsErrorCode::CantOpen)?;
    // SAFETY: registration is serialized by the caller holding `SqliteGuard`,
    // and `Io`/`Vfs` use the matching store and callback types.
    let registration =
        unsafe { rsqlite_vfs::register_vfs::<Io, Vfs>(name, Box::new(os), false) }.map_err(registration_error)?;
    // The VFS lives as long as the Wasm instance.
    registration.into_raw();
    Ok(())
}

pub(super) fn contains(name: &str) -> VfsResult<bool> {
    Ok(settle(exists(name), VfsErrorCode::IoAccess)?.is_truthy())
}

pub(super) fn delete(name: &str) -> VfsResult<()> {
    settle(remove(name), VfsErrorCode::IoDelete).map(drop)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use js_sys::Function;
    use rusqlite::ffi;
    use wasm_bindgen_futures::JsFuture;

    use super::*;
    use crate::{
        Database, DatabaseKey,
        connection::{Filesystem as _, os_unknown},
    };

    #[wasm_bindgen(inline_js = r#"
export function holdNextOpfsPageRead(pageSize) {
    const postMessage = Worker.prototype.postMessage;
    let intercepted = false;
    let holdReply;
    const heldReply = new Promise(resolve => { holdReply = resolve; });

    Worker.prototype.postMessage = function(request, transfer) {
        if (request?.op === "read" && request.args[1] === 0 && request.args[2] === pageSize) {
            intercepted = true;
            Worker.prototype.postMessage = postMessage;
            const onmessage = this.onmessage;
            this.onmessage = event => {
                if (event.data.seq !== request.seq) {
                    onmessage.call(this, event);
                    return;
                }
                this.onmessage = onmessage;
                holdReply(() => {
                    onmessage.call(this, event);
                    return event.data.value?.byteLength;
                });
            };
        }
        return postMessage.call(this, request, transfer);
    };

    return async () => {
        Worker.prototype.postMessage = postMessage;
        if (!intercepted) throw new Error("SQLite did not request the first database page");
        const forward = await heldReply;
        if (forward() !== pageSize) throw new Error("OPFS did not return a complete page");
    };
}
"#)]
    extern "C" {
        #[wasm_bindgen(js_name = holdNextOpfsPageRead)]
        fn hold_next_opfs_page_read(page_size: u32) -> Function;
    }

    /// Runs rsqlite-vfs's file conformance checks against a real worker-backed file.
    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn worker_file_passes_the_vfs_file_test_suite() {
        let sqlite = SqliteGuard::lock();
        super::super::os_unknown::ensure_vfs_installed(&sqlite).unwrap();
        let name = format!("vfs-suite-{}", uuid::Uuid::new_v4());
        let id = settle(open(&name, true), VfsErrorCode::CantOpen)
            .unwrap()
            .as_f64()
            .unwrap();
        let mut file = WorkerFile::Opfs(id);
        rsqlite_vfs::test_suite::test_vfs_file(&mut file).unwrap();
        settle(close(id), VfsErrorCode::IoClose).unwrap();
        settle(remove(&name), VfsErrorCode::IoDelete).unwrap();
    }

    /// Runs rsqlite-vfs's file conformance checks against a real worker-backed file, outside the root directory.
    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn worker_file_in_deep_path_passes_the_vfs_file_test_suite() {
        let sqlite = SqliteGuard::lock();
        super::super::os_unknown::ensure_vfs_installed(&sqlite).unwrap();
        let name = format!("vfs-suite-{}/a/b/c/database", uuid::Uuid::new_v4());
        let id = settle(open(&name, true), VfsErrorCode::CantOpen)
            .unwrap()
            .as_f64()
            .unwrap();
        let mut file = WorkerFile::Opfs(id);
        rsqlite_vfs::test_suite::test_vfs_file(&mut file).unwrap();
        settle(close(id), VfsErrorCode::IoClose).unwrap();
        settle(remove(&name), VfsErrorCode::IoDelete).unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn settle_fails_when_the_promise_never_settles() {
        let error = settle(Promise::new(&mut |_, _| {}), VfsErrorCode::IoRead).unwrap_err();
        assert!(error.to_string().contains("TimeoutError"), "{error}");
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn reopening_after_a_timed_out_opfs_read_restores_database_access() {
        let name = format!("opfs-timeout-{}.db", uuid::Uuid::new_v4());
        let key = DatabaseKey::generate();
        let (conn, filesystem) = os_unknown::open(&name, &key).await.unwrap();
        let sqlite = SqliteGuard::lock();
        let read = || conn.query_row("SELECT value FROM timeout_probe", [], |row| row.get::<_, i64>(0));
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE timeout_probe (value INTEGER);
             INSERT INTO timeout_probe VALUES (42);
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        assert_eq!(read().unwrap(), 42);
        let page_size = conn
            .pragma_query_value(None, "cipher_page_size", |row| row.get::<_, String>(0))
            .unwrap();
        let page_size = page_size.parse().unwrap();

        // Force a new page read and cache BEGIN while the schema is still readable.
        conn.execute_batch("PRAGMA shrink_memory").unwrap();
        let mut begin = conn.prepare_cached("BEGIN IMMEDIATE TRANSACTION").unwrap();

        // Hold one real reply until the caller hits the VFS timeout.
        let release_reply = hold_next_opfs_page_read(page_size);
        let timed_out = read();
        let released: Promise = release_reply.call0(&JsValue::UNDEFINED).unwrap().into();
        JsFuture::from(released).await.unwrap();

        let retry = read();
        let write = begin.execute([]).and_then(|_| conn.execute_batch("ROLLBACK"));
        drop(begin);
        drop(sqlite);
        conn.close().unwrap();
        let (conn, _) = os_unknown::open(&name, &key).await.unwrap();
        let reopened_read = conn.query_row("SELECT value FROM timeout_probe", [], |row| row.get::<_, i64>(0));
        let reopened_write = conn.execute_batch("BEGIN IMMEDIATE TRANSACTION; ROLLBACK;");
        conn.close().unwrap();
        filesystem.delete(&name).await.unwrap();

        assert_eq!(
            timed_out.unwrap_err().sqlite_extended_error_code(),
            Some(ffi::SQLITE_IOERR_READ)
        );
        assert!(
            retry.is_err() && write.is_err(),
            "expected the timed-out connection to fail"
        );
        assert_eq!(reopened_read.unwrap(), 42);
        reopened_write.unwrap();
    }

    #[core_crypto_macros::jspi_wasm_bindgen_test]
    async fn database_reopens_its_connection_after_an_opfs_timeout() {
        let name = format!("opfs-recovery-{}.db", uuid::Uuid::new_v4());
        let db = Database::open(&name, &DatabaseKey::generate()).await.unwrap();
        db.update_key(&DatabaseKey::generate()).await.unwrap();
        db.conn()
            .await
            .unwrap()
            .execute_batch(
                "CREATE TABLE timeout_probe (value INTEGER);
                 INSERT INTO timeout_probe VALUES (42);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        let page_size: String = db
            .conn()
            .await
            .unwrap()
            .pragma_query_value(None, "cipher_page_size", |row| row.get(0))
            .unwrap();
        db.conn().await.unwrap().execute_batch("PRAGMA shrink_memory").unwrap();

        let release_reply = hold_next_opfs_page_read(page_size.parse().unwrap());
        let timed_out = db
            .conn()
            .await
            .unwrap()
            .query_row("SELECT value FROM timeout_probe", [], |row| row.get::<_, i64>(0));
        let released: Promise = release_reply.call0(&JsValue::UNDEFINED).unwrap().into();
        JsFuture::from(released).await.unwrap();
        assert_eq!(
            timed_out.unwrap_err().sqlite_extended_error_code(),
            Some(ffi::SQLITE_IOERR_READ)
        );

        let recovered = db
            .conn()
            .await
            .unwrap()
            .query_row("SELECT value FROM timeout_probe", [], |row| row.get::<_, i64>(0));
        assert_eq!(recovered.unwrap(), 42);
        let transaction = db.new_transaction().await.unwrap();
        transaction
            .conn()
            .unwrap()
            .execute("INSERT INTO timeout_probe VALUES (43)", [])
            .unwrap();
        transaction.commit().await.unwrap();
        assert_eq!(
            db.conn()
                .await
                .unwrap()
                .query_row("SELECT sum(value) FROM timeout_probe", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            85
        );
        Arc::into_inner(db).unwrap().wipe().await.unwrap();
    }
}
