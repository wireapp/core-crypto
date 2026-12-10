import { afterEach, beforeEach, describe, it } from "mocha";
import { expect } from "chai";
import { getPage } from "../shared/utils";

declare global {
    /** What `initWasmModule`'s callbacks were called with, as `name: message`. */
    var reported: Reported;
}

interface Reported {
    fatal: string[];
    uncaught: string[];
}

describe("worker", () => {
    // Starts the worker again, this time with callbacks that record what they're called with.
    beforeEach(async () => {
        await getPage().reload();
        await getPage().evaluate(async () => {
            globalThis.reported = { fatal: [], uncaught: [] };
            const record = (into: string[]) => async (error: unknown) => {
                const e = error as Error | undefined;
                into.push(`${e?.name}: ${e?.message}`);
            };
            // @ts-expect-error runtime browser import
            globalThis.ccModule = await import("/corecrypto.js");
            await globalThis.ccModule.initWasmModule({
                path: "/core_crypto_ffi.wasm",
                onFatal: record(globalThis.reported.fatal),
                onUncaughtWorkerError: record(globalThis.reported.uncaught),
            });
        });
    });

    // Tests change the page and the worker. Load the module again before the root hooks of the other test files run.
    afterEach(async () => {
        await getPage().reload();
        await getPage().evaluate(async () => {
            // @ts-expect-error runtime browser import
            globalThis.ccModule = await import("/corecrypto.js");
            await globalThis.ccModule.initWasmModule({
                path: "/core_crypto_ffi.wasm",
                onFatal: async (error: Error) => console.error(error),
            });
        });
    });

    /** Runs `source` as a module in the worker. */
    async function runInWorker(source: string) {
        const workers = getPage().workers();
        expect(workers).to.have.length(1);
        // Imported rather than evaluated: the browser mutes errors from code the test evaluates directly.
        await workers[0]!.evaluate(async (source) => {
            const blob = new Blob([source], { type: "text/javascript" });
            await import(URL.createObjectURL(blob));
        }, source);
    }

    /** Runs `trigger`, and returns what the callbacks were called with right after. */
    async function reportedAfter(
        trigger: () => Promise<void>,
    ): Promise<Reported> {
        await trigger();
        return getPage().evaluate(async () => {
            await new Promise((resolve) => setTimeout(resolve, 300));
            return globalThis.reported;
        });
    }

    const throwInWorker = `setTimeout(() => { throw new TypeError("thrown in the worker"); });`;

    it("an uncaught error in the worker reaches onUncaughtWorkerError", async () => {
        expect(
            await reportedAfter(() => runInWorker(throwInWorker)),
        ).to.deep.equal({
            fatal: [],
            uncaught: ["TypeError: thrown in the worker"],
        });
    });

    it("an unhandled rejection in the worker reaches onUncaughtWorkerError", async () => {
        expect(
            await reportedAfter(() =>
                runInWorker(
                    `void Promise.reject(new TypeError("rejected in the worker"));`,
                ),
            ),
        ).to.deep.equal({
            fatal: [],
            uncaught: ["TypeError: rejected in the worker"],
        });
    });

    it("a trap outside a call reaches onFatal", async () => {
        const { fatal } = await reportedAfter(() =>
            runInWorker(
                `setTimeout(() => { throw new WebAssembly.RuntimeError("unreachable"); });`,
            ),
        );
        expect(fatal).to.deep.equal([
            "Error: core-crypto's worker stopped: RuntimeError: unreachable",
        ]);
    });

    it("the worker keeps serving calls after an uncaught error", async () => {
        await runInWorker(throwInWorker);
        const result = await getPage().evaluate(async () =>
            globalThis.ccModule.cipherSuiteDefault().then(
                () => "returned",
                (e: Error) => `threw ${e.name}`,
            ),
        );
        expect(result).to.equal("returned");
    });

    /** Ends the worker from the inside, so the page gets no error and no message. */
    async function closeWorker() {
        const workers = getPage().workers();
        expect(workers).to.have.length(1);
        // `self.close()` ends the evaluation along with the worker.
        await workers[0]!.evaluate(() => self.close()).catch(() => {});
    }

    it("onFatal learns when the worker goes away", async () => {
        expect(await reportedAfter(closeWorker)).to.deep.equal({
            fatal: ["Error: core-crypto's worker went away"],
            uncaught: [],
        });
    });

    it("calls fail once the worker is gone", async () => {
        await closeWorker();

        const result = await getPage().evaluate(async () => {
            const call = globalThis.ccModule.cipherSuiteDefault().then(
                () => "returned",
                (e: Error) => `threw ${e.name}`,
            );
            const hang = new Promise((resolve) =>
                setTimeout(() => resolve("hung"), 2000),
            );
            return (await Promise.race([call, hang])) as string;
        });
        expect(result).to.equal("threw ChannelClosedError");
    });

    it("no callback is called while the worker runs", async () => {
        expect(await reportedAfter(async () => {})).to.deep.equal({
            fatal: [],
            uncaught: [],
        });
    });
});
