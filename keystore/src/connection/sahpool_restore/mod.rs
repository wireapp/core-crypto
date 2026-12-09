//! Moves databases back from CoreCrypto 12's OPFS pool, so that downgrading from CoreCrypto 12 keeps them.
//!
//! CoreCrypto 12 keeps each database file in a pool of OPFS files under `core-crypto-sahpool/.opaque/`, with random
//! file names. Each pool file starts with a 4096-byte header: the name of the file it holds, NUL-padded to 512 bytes,
//! then four bytes of flags. The file's contents follow the header, exactly as SQLite wrote them. A pool file whose
//! name is empty is a free slot.
//!
//! The pool's own VFS needs synchronous access handles, which only exist in workers, so this uses the asynchronous
//! OPFS API instead. It copies the contents of the database, its WAL and its rollback journal to where CoreCrypto 11
//! keeps them. SQLite applies the WAL when it opens the database.
//!
//! Only once they're copied are the pool files removed, the database file first. If this is interrupted before then,
//! the next open copies them again: whatever the pool has is newer than anything at CoreCrypto 11's location. If it's
//! interrupted after the database file was removed, the next open finds only the WAL or journal in the pool, and
//! removes them. They must not stay there: upgrading again would move the database into the pool next to them, and
//! SQLite would apply that old WAL to it.

#[cfg(test)]
mod tests;

use js_sys::{AsyncIterator, Reflect, Uint8Array};
use rsqlite_vfs::{VfsError, VfsErrorCode};
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    File, FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions, FileSystemGetFileOptions,
    FileSystemWritableFileStream, Window, WorkerGlobalScope,
};

use crate::{CryptoKeystoreError, CryptoKeystoreResult};

/// The pool's directory in the OPFS root, and the directory in it which holds the pool files.
const POOL_FILES: [&str; 2] = ["core-crypto-sahpool", ".opaque"];
/// Where CoreCrypto 11 keeps its databases, in the OPFS root.
const LEGACY_DIRECTORY: &str = "core-crypto";
/// Each pool file starts with the name of the file it holds, NUL-padded to this many bytes.
const HEADER_NAME_SIZE: usize = 512;
/// A file's contents start here in every pool file.
const HEADER_SIZE: usize = 4096;
/// What SQLite appends to a database's name to name its WAL and rollback journal, after the empty suffix of the
/// database itself.
///
/// The pool files are removed in this order, so the database file must come first.
const FILE_SUFFIXES: [&str; 3] = ["", "-wal", "-journal"];

/// One pool file that holds part of the database being moved back.
struct PoolFile {
    /// The pool file's own name, in the pool's directory.
    opaque: String,
    file: File,
}

fn error(context: &'static str, code: VfsErrorCode, message: String) -> CryptoKeystoreError {
    CryptoKeystoreError::opfs(context)(VfsError::new(code, message.into()))
}

fn js_error(context: &'static str, code: VfsErrorCode) -> impl FnOnce(JsValue) -> CryptoKeystoreError {
    move |value| {
        let get = |key: &str| Reflect::get(&value, &key.into()).ok().and_then(|x| x.as_string());
        let message = format!(
            "OPFS {}: {}",
            get("name").as_deref().unwrap_or("error"),
            get("message").unwrap_or_else(|| format!("{value:?}"))
        );
        error(context, code, message)
    }
}

fn is_not_found(value: &JsValue) -> bool {
    Reflect::get(value, &"name".into())
        .ok()
        .and_then(|name| name.as_string())
        .is_some_and(|name| name == "NotFoundError")
}

/// Walk down from the OPFS root through `path`.
///
/// Creates missing directories if `create` is set. Otherwise returns `None` if any of them doesn't exist.
async fn directory(path: &[&str], create: bool) -> CryptoKeystoreResult<Option<FileSystemDirectoryHandle>> {
    const CONTEXT: &str = "opening an OPFS directory";
    let global = js_sys::global();
    let storage = if let Some(window) = global.dyn_ref::<Window>() {
        window.navigator().storage()
    } else if let Some(worker) = global.dyn_ref::<WorkerGlobalScope>() {
        worker.navigator().storage()
    } else {
        return Err(error(CONTEXT, VfsErrorCode::CantOpen, "no OPFS in this context".into()));
    };
    let mut directory: FileSystemDirectoryHandle = JsFuture::from(storage.get_directory())
        .await
        .map_err(js_error(CONTEXT, VfsErrorCode::CantOpen))?
        .unchecked_into();
    let options = FileSystemGetDirectoryOptions::new();
    options.set_create(create);
    for name in path {
        directory = match JsFuture::from(directory.get_directory_handle_with_options(name, &options)).await {
            Ok(child) => child.unchecked_into(),
            Err(error) if !create && is_not_found(&error) => return Ok(None),
            Err(error) => return Err(js_error(CONTEXT, VfsErrorCode::CantOpen)(error)),
        };
    }
    Ok(Some(directory))
}

/// Find the pool files that hold `name`, its WAL, and its rollback journal, in the order of [`FILE_SUFFIXES`].
async fn find(pool: &FileSystemDirectoryHandle, name: &str) -> CryptoKeystoreResult<[Option<PoolFile>; 3]> {
    const CONTEXT: &str = "listing CoreCrypto 12's OPFS pool";
    let read_error = || js_error(CONTEXT, VfsErrorCode::IoRead);
    let wanted = FILE_SUFFIXES.map(|suffix| format!("{name}{suffix}"));
    let mut found = [None, None, None];

    let handles: AsyncIterator = pool.values();
    loop {
        let next = JsFuture::from(handles.next().map_err(read_error())?)
            .await
            .map_err(read_error())?;
        if Reflect::get(&next, &"done".into()).map_err(read_error())?.is_truthy() {
            break;
        }
        let Ok(handle) = Reflect::get(&next, &"value".into())
            .map_err(read_error())?
            .dyn_into::<FileSystemFileHandle>()
        else {
            continue;
        };
        let file: File = JsFuture::from(handle.get_file())
            .await
            .map_err(read_error())?
            .unchecked_into();
        // Shorter files can't have contents, only an incomplete header: the pool treats them as free slots.
        if file.size() < HEADER_SIZE as f64 {
            continue;
        }
        let header = JsFuture::from(
            file.slice_with_f64_and_f64(0.0, HEADER_NAME_SIZE as f64)
                .map_err(read_error())?
                .array_buffer(),
        )
        .await
        .map_err(read_error())?;
        let header = Uint8Array::new(&header).to_vec();
        let length = header.iter().position(|&byte| byte == 0).unwrap_or(header.len());
        let Some(index) = wanted.iter().position(|wanted| wanted.as_bytes() == &header[..length]) else {
            continue;
        };
        if found[index].is_some() {
            return Err(error(
                CONTEXT,
                VfsErrorCode::Corrupt,
                format!("more than one file in the pool holds {:?}", wanted[index]),
            ));
        }
        found[index] = Some(PoolFile {
            opaque: handle.name(),
            file,
        });
    }
    Ok(found)
}

/// Replace the file `name` in `directory` with the contents of the pool file `file`, creating it if necessary.
///
/// The file is replaced only once all of it has been written.
async fn copy(file: &File, directory: &FileSystemDirectoryHandle, name: &str) -> CryptoKeystoreResult<()> {
    const CONTEXT: &str = "copying a file from CoreCrypto 12's OPFS pool";
    let write_error = || js_error(CONTEXT, VfsErrorCode::IoWrite);
    let options = FileSystemGetFileOptions::new();
    options.set_create(true);
    let handle: FileSystemFileHandle = JsFuture::from(directory.get_file_handle_with_options(name, &options))
        .await
        .map_err(js_error(CONTEXT, VfsErrorCode::CantOpen))?
        .unchecked_into();
    // Writes to a temporary file, which replaces the original on `close`.
    let stream: FileSystemWritableFileStream = JsFuture::from(handle.create_writable())
        .await
        .map_err(js_error(CONTEXT, VfsErrorCode::CantOpen))?
        .unchecked_into();
    let contents = file.slice_with_f64(HEADER_SIZE as f64).map_err(write_error())?;
    let written = match stream.write_with_blob(&contents) {
        Ok(promise) => JsFuture::from(promise).await,
        Err(error) => Err(error),
    };
    if let Err(error) = written {
        // Discards the temporary file. The original is unchanged, and this error is the one worth reporting.
        let _ = JsFuture::from(stream.abort()).await;
        return Err(write_error()(error));
    }
    JsFuture::from(stream.close()).await.map_err(write_error())?;
    Ok(())
}

/// Remove the file `name` from `directory`, if it exists.
async fn remove(directory: &FileSystemDirectoryHandle, name: &str, context: &'static str) -> CryptoKeystoreResult<()> {
    match JsFuture::from(directory.remove_entry(name)).await {
        Err(error) if !is_not_found(&error) => Err(js_error(context, VfsErrorCode::IoDelete)(error)),
        _ => Ok(()),
    }
}

/// Move the database `name` back from CoreCrypto 12's OPFS pool to where CoreCrypto 11 keeps it, if the pool has it.
///
/// Whatever the pool has replaces the files at CoreCrypto 11's location. A WAL or rollback journal the pool has
/// without its database is only removed.
///
/// Fails if a pool file can't be removed, which is the case while CoreCrypto 12 has the pool open in another tab:
/// opening the database at CoreCrypto 11's location then would let the pool's older copy come back after the next
/// upgrade.
pub(super) async fn restore(name: &str) -> CryptoKeystoreResult<()> {
    let Some(pool) = directory(&POOL_FILES, false).await? else {
        return Ok(());
    };
    let found = find(&pool, name).await?;

    // The database itself, as opposed to a WAL or journal left without it.
    if found[0].is_some() {
        log::info!("moving the database back from CoreCrypto 12's OPFS pool");
        let mut path = std::iter::once(LEGACY_DIRECTORY)
            .chain(name.split('/'))
            .collect::<Vec<_>>();
        let filename = path.pop().expect("the name has at least one element");
        let Some(legacy) = directory(&path, true).await? else {
            unreachable!("`directory` creates missing directories when asked to");
        };
        for (suffix, pool_file) in FILE_SUFFIXES.iter().zip(&found) {
            let legacy_file = format!("{filename}{suffix}");
            match pool_file {
                Some(PoolFile { file, .. }) => copy(file, &legacy, &legacy_file).await?,
                // An older copy of the database left this behind. SQLite must not apply it to the pool's copy.
                None => remove(&legacy, &legacy_file, "deleting a stale file").await?,
            }
        }
    }

    for PoolFile { opaque, .. } in found.into_iter().flatten() {
        remove(&pool, &opaque, "removing a file from CoreCrypto 12's OPFS pool").await?;
    }
    Ok(())
}
