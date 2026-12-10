# What's New in CC 12

CC 12 changes how CoreCrypto runs in browsers: all of it now runs in a dedicated web worker.

> [!NOTE]
> This release only affects the browser package, `@wireapp/core-crypto`, and breaks existing code that uses it. We
> provide a [migration guide](migration/typescript.md).
>
> Nothing changes for Android, iOS, the JVM, or the native TypeScript package, `@wireapp/core-crypto-native`.

## CoreCrypto in a web worker

In CC 11, CoreCrypto ran on the page's thread, and SQLite reached OPFS through a separate worker. OPFS only offers
synchronous file access in workers, so every file operation was a round trip to that worker, and CoreCrypto relied on
_JS Promise Integration_ (JSPI) to wait for it without blocking the page.

CC 12 moves all of CoreCrypto into a dedicated worker instead. SQLite uses OPFS's synchronous file access directly, so
browsers no longer need to support JSPI.

`initWasmModule()` starts the worker from `worker.js`, which ships next to `corecrypto.js`. The page talks to the worker
by passing messages, so every call into CoreCrypto now returns a promise, including constructors and calls that used to
be synchronous. Log messages are sent from the worker to the page too, and CoreCrypto no longer waits for the logger to
handle them.
