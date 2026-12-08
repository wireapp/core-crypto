import { expect } from "chai";
import { runOnPlatform, setup, teardown } from "./utils";
import { afterEach, beforeEach, describe } from "mocha";

beforeEach(async () => {
    await setup();
});

afterEach(async () => {
    await teardown();
});

describe("conversation", () => {
    it("should allow inviting members", async () => {
        const result = await runOnPlatform(async () => {
            const alice = await helpers.ccInit();
            const bob = await helpers.ccInit();
            const convId = await helpers.createConversation(alice);
            const groupInfo = await helpers.invite(alice, bob, convId);
            return {
                isPlaintext:
                    groupInfo.encryptionType ===
                    ccModule.GroupInfoEncryptionType.Plaintext,
                isFullRatchetTree:
                    groupInfo.ratchetTreeType === ccModule.RatchetTreeType.Full,
            };
        });
        expect(result.isPlaintext).to.equal(true);
        expect(result.isFullRatchetTree).to.equal(true);
    });

    it("should allow sending messages", async () => {
        const messageText = "Hello world!";
        const [decryptedByAlice, decryptedByBob] = await runOnPlatform(
            async (messageText) => {
                const alice = await helpers.ccInit();
                const bob = await helpers.ccInit();
                const convId = await helpers.createConversation(alice);
                await helpers.invite(alice, bob, convId);
                return await helpers.roundTripMessage(
                    alice,
                    bob,
                    convId,
                    messageText,
                );
            },
            messageText,
        );
        expect(decryptedByAlice).to.equal(messageText);
        expect(decryptedByBob).to.equal(messageText);
    });

    it("should allow decrypting targeted messages", async () => {
        const results = await runOnPlatform(async () => {
            const alice = await helpers.ccInit();
            const bobId = await helpers.newClientId();
            const bob = await helpers.ccInit({ clientId: bobId });
            const conversationId = await helpers.createConversation(alice);
            await helpers.invite(alice, bob, conversationId);

            const persistedMessage = new TextEncoder().encode(
                "This persisted message targets Bob",
            );
            const persistedCiphertext = await alice.transaction((ctx) =>
                ctx.encryptTargetedMessage(
                    conversationId,
                    bobId,
                    ccModule.TargetedMessagePolicy.Persisted,
                    persistedMessage,
                ),
            );
            const [persistedDecrypted] = await bob.transaction((ctx) =>
                ctx.decryptMessage(conversationId, persistedCiphertext),
            );

            const transientMessage = new TextEncoder().encode(
                "This transient message targets Bob",
            );
            const transientCiphertext = await alice.transaction((ctx) =>
                ctx.encryptTargetedMessage(
                    conversationId,
                    bobId,
                    ccModule.TargetedMessagePolicy.Transient,
                    transientMessage,
                ),
            );
            const [transientDecrypted] = await bob.transaction((ctx) =>
                ctx.decryptMessage(conversationId, transientCiphertext),
            );

            const decoder = new TextDecoder();

            return {
                persistedMessage: decoder.decode(persistedMessage),
                persistedPlaintext:
                    ccModule.DecryptionOutcome.Decrypted.instanceOf(
                        persistedDecrypted,
                    ) &&
                    ccModule.DecryptedMessage.PersistedTargeted.instanceOf(
                        persistedDecrypted.inner.decryptedMessage,
                    )
                        ? decoder.decode(
                              persistedDecrypted.inner.decryptedMessage.inner
                                  .plaintext,
                          )
                        : "wrong decryption outcome",
                transientMessage: decoder.decode(transientMessage),
                transientPlaintext:
                    ccModule.DecryptionOutcome.Decrypted.instanceOf(
                        transientDecrypted,
                    ) &&
                    ccModule.DecryptedMessage.TransientTargeted.instanceOf(
                        transientDecrypted.inner.decryptedMessage,
                    )
                        ? decoder.decode(
                              transientDecrypted.inner.decryptedMessage.inner
                                  .plaintext,
                          )
                        : "wrong decryption outcome",
            };
        });

        expect(results.persistedPlaintext).to.equal(results.persistedMessage);
        expect(results.transientPlaintext).to.equal(results.transientMessage);
    });

    it("should allow decrypting transient messages", async () => {
        const results = await runOnPlatform(async () => {
            const alice = await helpers.ccInit();
            const bob = await helpers.ccInit();
            const conversationId = await helpers.createConversation(alice);
            await helpers.invite(alice, bob, conversationId);

            const message = new TextEncoder().encode(
                "This is a transient message",
            );
            const ciphertext = await alice.transaction((ctx) =>
                ctx.encryptTransientMessage(conversationId, message),
            );
            const [decrypted] = await bob.transaction((ctx) =>
                ctx.decryptMessage(conversationId, ciphertext),
            );

            const decoder = new TextDecoder();

            return {
                message: decoder.decode(message),
                plaintext:
                    ccModule.DecryptionOutcome.Decrypted.instanceOf(
                        decrypted,
                    ) &&
                    ccModule.DecryptedMessage.Transient.instanceOf(
                        decrypted.inner.decryptedMessage,
                    )
                        ? decoder.decode(
                              decrypted.inner.decryptedMessage.inner.plaintext,
                          )
                        : "wrong decryption outcome",
            };
        });

        expect(results.plaintext).to.equal(results.message);
    });

    it("should move members to a successor in the new cipher suite on reinit", async () => {
        const messageText = "Hello successor";
        const results = await runOnPlatform(async (messageText) => {
            const newCipherSuite =
                ccModule.CipherSuite.Mls128Mlkem768x25519Aes128gcmSha256Ed25519;
            const aliceId = await helpers.newClientId();
            const alice = await helpers.ccInit({ clientId: aliceId });
            const bobId = await helpers.newClientId();
            const bob = await helpers.ccInit({ clientId: bobId });
            const conversationId = await helpers.createConversation(bob);
            await helpers.invite(bob, alice, conversationId);

            const newConversationId = await helpers.newConversationId();
            await bob.transaction((ctx) =>
                ctx.reinitConversation(
                    conversationId,
                    newConversationId,
                    newCipherSuite,
                ),
            );
            const { commit } = await deliveryService.getLatestCommitBundle();

            const [reinit] = await alice.transaction((ctx) =>
                ctx.decryptMessage(conversationId, commit),
            );
            const reinitMessage =
                ccModule.DecryptionOutcome.Decrypted.instanceOf(reinit) &&
                ccModule.DecryptedMessage.ReInit.instanceOf(
                    reinit.inner.decryptedMessage,
                )
                    ? reinit.inner.decryptedMessage.inner
                    : undefined;

            const aliceKeyPackage = await alice.transaction(async (ctx) => {
                const credentialRef = await ctx.addCredential(
                    await ccModule.Credential.basic(newCipherSuite, aliceId),
                );
                return await ctx.generateKeyPackage(credentialRef);
            });
            const successorId = await bob.transaction(async (ctx) => {
                const credentialRef = await ctx.addCredential(
                    await ccModule.Credential.basic(newCipherSuite, bobId),
                );
                return await ctx.completeConversationReinit(
                    conversationId,
                    credentialRef,
                    [aliceKeyPackage],
                );
            });

            const { welcome } = await deliveryService.getLatestCommitBundle();
            const joinedId = await alice.transaction((ctx) =>
                ctx.processWelcomeMessage(welcome!),
            );

            const members = [];
            for (const member of [alice, bob]) {
                members.push({
                    oldConversationExists: await member.transaction((ctx) =>
                        ctx.conversationExists(conversationId),
                    ),
                    successorCipherSuite: await member.transaction((ctx) =>
                        ctx.conversationCipherSuite(newConversationId),
                    ),
                });
            }

            const message = new TextEncoder().encode(messageText);
            const ciphertext = await alice.transaction((ctx) =>
                ctx.encryptMessage(newConversationId, message),
            );
            const [decrypted] = await bob.transaction((ctx) =>
                ctx.decryptMessage(newConversationId, ciphertext),
            );

            return {
                newCipherSuite,
                reinitIsReInit: reinitMessage !== undefined,
                reinitNewConversationIdMatches:
                    await reinitMessage?.newConversationId.equals(
                        newConversationId,
                    ),
                reinitCipherSuite: reinitMessage?.cipherSuite,
                successorIdMatches: await successorId.equals(newConversationId),
                joinedIdMatches: await joinedId.equals(newConversationId),
                members,
                plaintext:
                    ccModule.DecryptionOutcome.Decrypted.instanceOf(
                        decrypted,
                    ) &&
                    ccModule.DecryptedMessage.ApplicationMessage.instanceOf(
                        decrypted.inner.decryptedMessage,
                    )
                        ? new TextDecoder().decode(
                              decrypted.inner.decryptedMessage.inner.plaintext,
                          )
                        : "wrong decryption outcome",
            };
        }, messageText);

        expect(results.reinitIsReInit).to.equal(true);
        expect(results.reinitNewConversationIdMatches).to.equal(true);
        expect(results.reinitCipherSuite).to.equal(results.newCipherSuite);
        expect(results.successorIdMatches).to.equal(true);
        expect(results.joinedIdMatches).to.equal(true);
        for (const member of results.members) {
            expect(member.oldConversationExists).to.equal(false);
            expect(member.successorCipherSuite).to.equal(
                results.newCipherSuite,
            );
        }
        expect(results.plaintext).to.equal(messageText);
    });
});
