#[cfg(not(target_os = "unknown"))]
use std::sync::mpsc;
use std::{
    collections::BTreeMap,
    ops::Deref as _,
    sync::{Arc, LazyLock, Once},
};

#[cfg(target_os = "unknown")]
use js_sys::wasm_bindgen::JsValue;
use log::{
    Level, LevelFilter, Metadata, Record,
    kv::{Key, Value, VisitSource},
};
use log_reload::ReloadLog;

/// Defines the log level for CoreCrypto.
#[derive(Debug, Clone, Copy, Default, uniffi::Enum)]
#[repr(u8)]
#[expect(missing_docs)] // these are standard log levels and additional docs are pointless
pub enum CoreCryptoLogLevel {
    Off = 1,
    Trace,
    Debug,
    Info,
    #[default]
    Warn,
    Error,
}

impl From<CoreCryptoLogLevel> for LevelFilter {
    fn from(value: CoreCryptoLogLevel) -> LevelFilter {
        match value {
            CoreCryptoLogLevel::Off => LevelFilter::Off,
            CoreCryptoLogLevel::Trace => LevelFilter::Trace,
            CoreCryptoLogLevel::Debug => LevelFilter::Debug,
            CoreCryptoLogLevel::Info => LevelFilter::Info,
            CoreCryptoLogLevel::Warn => LevelFilter::Warn,
            CoreCryptoLogLevel::Error => LevelFilter::Error,
        }
    }
}

impl From<Level> for CoreCryptoLogLevel {
    fn from(value: Level) -> Self {
        match value {
            Level::Warn => CoreCryptoLogLevel::Warn,
            Level::Error => CoreCryptoLogLevel::Error,
            Level::Info => CoreCryptoLogLevel::Info,
            Level::Debug => CoreCryptoLogLevel::Debug,
            Level::Trace => CoreCryptoLogLevel::Trace,
        }
    }
}

/// An error returned by a `CoreCryptoLogger` callback implementation.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum LoggingError {
    #[error("panic or otherwise unexpected error from foreign code")]
    Ffi(#[from] uniffi::UnexpectedUniFFICallbackError),
}

/// A callback interface for forwarding CoreCrypto log messages to the platform's logging system.
//
// Async because the Kotlin/JS and TypeScript bindings run CoreCrypto in a worker, where every call into the logger is
// a message to the page, and the Kotlin bindings share one API across their targets. Calls are not awaited by the
// code that logs; see `LogShim::log`.
#[uniffi::export(with_foreign)]
#[cfg_attr(target_os = "unknown", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_os = "unknown"), async_trait::async_trait)]
pub trait CoreCryptoLogger: std::fmt::Debug + Send + Sync {
    /// CoreCrypto will call this method whenever it needs to log a message.
    ///
    /// CoreCrypto doesn't wait for this call, so a message can arrive after the CoreCrypto call that logged it has
    /// returned. This function catches panics and other unexpected errors. In those cases, it writes to `stderr`, or
    /// to the console on Wasm.
    async fn log(
        &self,
        level: CoreCryptoLogLevel,
        message: String,
        context: Option<String>,
    ) -> Result<(), LoggingError>;
}

/// A message on its way to the foreign logger.
struct LogCall {
    logger: Arc<dyn CoreCryptoLogger>,
    level: CoreCryptoLogLevel,
    message: String,
    context: Option<String>,
}

impl LogCall {
    async fn forward(self) {
        if let Err(LoggingError::Ffi(meta_err @ uniffi::UnexpectedUniFFICallbackError { .. })) =
            self.logger.log(self.level, self.message.clone(), self.context).await
        {
            let report = format!("{meta_err} while attempting to produce {}", self.message);
            #[cfg(not(target_os = "unknown"))]
            eprintln!("{report}");
            #[cfg(target_os = "unknown")]
            web_sys::console::error_1(&JsValue::from(report));
        }
    }

    /// Forwards this message without waiting for the logger.
    ///
    /// `log::Log::log` is synchronous, so the call to the foreign logger can't be awaited there. Messages still reach
    /// the logger in the order they were logged, but they can arrive after their caller has returned.
    #[cfg(target_os = "unknown")]
    fn send(self) {
        // Tasks start in the order they were spawned.
        wasm_bindgen_futures::spawn_local(self.forward());
    }

    /// Forwards this message without waiting for the logger.
    ///
    /// `log::Log::log` is synchronous, so the call to the foreign logger can't be awaited there. Messages still reach
    /// the logger in the order they were logged, but they can arrive after their caller has returned.
    #[cfg(not(target_os = "unknown"))]
    fn send(self) {
        // One thread forwards every message, one after the other. Blocking the thread that logs instead could
        // deadlock: the foreign logger may need that very thread to run.
        static CALLS: LazyLock<mpsc::Sender<LogCall>> = LazyLock::new(|| {
            let (sender, receiver) = mpsc::channel::<LogCall>();
            std::thread::Builder::new()
                .name("core-crypto-logger".to_owned())
                .spawn(move || {
                    for call in receiver {
                        block_on(call.forward());
                    }
                })
                .expect("the logger thread can be spawned");
            sender
        });
        // The receiving thread never stops, so sending can't fail.
        let _ = CALLS.send(self);
    }
}

/// Runs `future` to completion on the current thread.
#[cfg(not(target_os = "unknown"))]
fn block_on<F: Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Wake, Waker};

    struct Unpark(std::thread::Thread);

    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        // A spurious wakeup only polls once more.
        std::thread::park();
    }
}

/// The uniffi log shim is a simple wrapper around the foreign implementer of the trait
///
/// Drops every message until a logger is set.
#[derive(Clone, Default)]
struct LogShim {
    logger: Option<Arc<dyn CoreCryptoLogger>>,
}

impl LogShim {
    fn adjusted_log_level(&self, metadata: &Metadata) -> Level {
        match (metadata.level(), metadata.target()) {
            // depress log level for refinery_core::traits since they are too verbose in transactions
            (level, "refinery_core::traits") if level >= Level::Info => Level::Trace,
            (level, "refinery_core::traits::sync") if level >= Level::Info => Level::Trace,
            (level, _) => level,
        }
    }
}

impl log::Log for LogShim {
    fn enabled(&self, metadata: &Metadata) -> bool {
        log::max_level() >= self.adjusted_log_level(metadata)
    }

    fn log(&self, record: &Record) {
        let Some(logger) = &self.logger else {
            return;
        };

        struct KeyValueVisitor<'kvs>(BTreeMap<Key<'kvs>, Value<'kvs>>);

        impl<'kvs> VisitSource<'kvs> for KeyValueVisitor<'kvs> {
            #[inline]
            fn visit_pair(&mut self, key: Key<'kvs>, value: Value<'kvs>) -> Result<(), log::kv::Error> {
                self.0.insert(key, value);
                Ok(())
            }
        }

        let kvs = record.key_values();
        let mut visitor = KeyValueVisitor(BTreeMap::new());
        let _ = kvs.visit(&mut visitor);

        if !self.enabled(record.metadata()) {
            return;
        }

        let message = format!("{}", record.args());
        let context = serde_json::to_string(&visitor.0).ok();

        // adjust the loglevel for sqlite migrations
        let loglevel = CoreCryptoLogLevel::from(self.adjusted_log_level(record.metadata()));

        LogCall {
            logger: logger.clone(),
            level: loglevel,
            message,
            context,
        }
        .send();
    }

    fn flush(&self) {}
}

static INIT_LOGGER: Once = Once::new();
static LOGGER: LazyLock<ReloadLog<LogShim>> = LazyLock::new(|| ReloadLog::new(LogShim::default()));

/// Initializes the logger.
#[uniffi::export]
pub fn set_logger(logger: Arc<dyn CoreCryptoLogger>) {
    LOGGER
        .handle()
        .replace(LogShim { logger: Some(logger) })
        .expect("no poisoned locks should be possible as we never panic while holding the lock");

    INIT_LOGGER.call_once(|| {
        log::set_logger(LOGGER.deref())
            .expect("no poisoned locks should be possible as we never panic while holding the lock");
        log::set_max_level(CoreCryptoLogLevel::default().into());
    });
}

/// Sets the maximum log level forwarded to the logger.
#[uniffi::export]
pub fn set_max_log_level(level: CoreCryptoLogLevel) {
    log::set_max_level(level.into());
}
