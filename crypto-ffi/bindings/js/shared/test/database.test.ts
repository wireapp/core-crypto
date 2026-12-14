import { runOnPlatform, setup, teardown } from "./utils";
import { afterEach, beforeEach, describe } from "mocha";
import { expect } from "chai";

beforeEach(async () => {
    await setup();
});

afterEach(async () => {
    await teardown();
});

describe("database", () => {
    it("open previously created db works", async () => {
        const result = await runOnPlatform(async () => {
            const key = await helpers.newDatabaseKey();
            const first = await helpers.newDatabase(undefined, key);
            const loc = await first.getLocation();
            first.uniffiDestroy();
            const db = await helpers.newDatabase(loc, key);
            return db !== undefined;
        });

        expect(result).to.equal(true);
    });

    it("can get the database location", async () => {
        const result = await runOnPlatform(async () => {
            const db = await helpers.newDatabase();
            return await db.getLocation();
        });

        expect(result).to.be.a("string");
    });

    it("in-memory database stores data", async () => {
        const result = await runOnPlatform(async () => {
            const database = await ccModule.Database.inMemory();
            const cc = await helpers.ccInit({ database });
            await cc.transaction(async (ctx) => {
                await ctx.setData(new Uint8Array([1, 2, 3]));
            });
            const data = await cc.transaction(async (ctx) => {
                return Array.from((await ctx.getData())!);
            });
            return { data };
        });

        expect(result).to.deep.equal({ data: [1, 2, 3] });
    });

    it("key must have correct length", async () => {
        const result = await runOnPlatform(async () => {
            try {
                await helpers.construct(
                    ccModule.DatabaseKey,
                    new Uint8Array(11),
                );
            } catch (err) {
                return ccModule.CoreCryptoError.Other.instanceOf(err);
            }
            throw new Error("Expected CoreCryptoError.Other");
        });
        expect(result).to.equal(true);
    });

    it("key update works", async () => {
        const [pubkey1, pubkey2] = await runOnPlatform(async () => {
            const key = await helpers.newDatabaseKey();
            const database = await helpers.newDatabase(undefined, key);
            const clientId = await helpers.newClientId();
            let cc = await helpers.ccInit({
                withBasicCredential: true,
                database,
                clientId,
            });

            const pubkey1 = (
                await cc.findCredentials({ clientId })
            )[0]!.publicKeyHash();

            const newKey = await helpers.newDatabaseKey();

            try {
                await database.updateKey(newKey);
            } catch (e) {
                console.error("updating database key caught:", e);
                console.error(JSON.stringify(e));
                throw e;
            }

            cc = await helpers.ccInit({
                withBasicCredential: false,
                database,
                clientId,
            });
            const pubkey2 = (
                await cc.findCredentials({ clientId })
            )[0]!.publicKeyHash();

            return [JSON.stringify(pubkey1), JSON.stringify(pubkey2)];
        });

        expect(JSON.parse(pubkey1)).to.deep.equal(JSON.parse(pubkey2));
    });
});
