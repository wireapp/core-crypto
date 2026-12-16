// This module exists so we can use Typescript to review how our mls functions should look in `mod.rs`.
//
// While this is a Typescript file, use care to write the function bodies in pure Javascript.
// They will be copied directly into the JS environment without any transpilation!
// Even so, just having the definitions written in this file instead of as string literals
// means that TSC can help us out in case we're using the interface wrong.
//
// Note in particular that functions _must not_ use a normal parameters list. Instead they must
// internally destructure the `arguments` list. This is to conform with the webdriver `.execute` API.

import { CipherSuite, CoreCrypto, CredentialType, Database, MlsTransport, } from "./corecrypto.js";

declare global {
    interface Window {
        CoreCrypto: typeof CoreCrypto;
        cc: CoreCrypto;
        database: Database;
        cipherSuite: CipherSuite;
        credentialType: CredentialType;
        deliveryService: MlsTransport;
    }
}

export async function ccNew() {
    const { CoreCrypto, ClientId, Credential, CredentialType, Database, DatabaseKey, DeviceId, Uuid, initWasmModule, cipherSuiteFromU16 } = await import("./corecrypto.js");
    await initWasmModule({ path: "core_crypto_ffi.wasm", onFatal: async (error) => console.error(error) });

    let [clientConfig] = arguments;
    const userId = await Uuid.create(clientConfig.userId);
    const deviceId = await DeviceId.fromHexString(clientConfig.deviceId);
    const clientId = await ClientId.create(userId, deviceId, "wire.com");
    const cipherSuites = await Promise.all(clientConfig.cipherSuites.map((n) => cipherSuiteFromU16(n)))

    const keyBytes = new Uint8Array(32);
    window.crypto.getRandomValues(keyBytes);
    const key = await DatabaseKey.create(keyBytes);
    const database = await Database.open(clientConfig.databaseName, key);

    window.CoreCrypto = CoreCrypto;
    window.cc = await window.CoreCrypto.new(database);
    window.database = database;
    await window.cc.transaction(async (ctx) => {
        await ctx.mlsInit(clientId, cipherSuites, window.deliveryService);
        for (const cipherSuite of cipherSuites) {
            await ctx.addCredential(await Credential.basic(cipherSuite, clientId));
        }
    });

    window.cipherSuite = clientConfig.cipherSuites[0];
    window.credentialType = CredentialType.Basic;

    window.deliveryService = {
        async sendCommitBundle() {
        },
        async sendMessage() {
        },
        async prepareForTransport(secret) {
            return secret.data
        }
    };
}

export async function addCredential() {
    const { Credential, cipherSuiteFromU16 } = await import("./corecrypto.js");
    const [cipherSuiteId] = arguments;
    const cipherSuite = await cipherSuiteFromU16(cipherSuiteId);

    const [existingCredential] = await window.cc.findCredentials({ credentialType: window.credentialType });
    const clientId = await existingCredential.clientId();
    await window.cc.transaction(async (ctx) => {
        await ctx.addCredential(await Credential.basic(cipherSuite, clientId));
    });
}

export async function getKeyPackage() {
    const { cipherSuiteFromU16 } = await import("./corecrypto.js");
    const [cipherSuiteId] = arguments;
    const cipherSuite = await cipherSuiteFromU16(cipherSuiteId);

    const credentials = await window.cc.findCredentials({ cipherSuite, credentialType: window.credentialType });
    const credential = credentials[0]
    const kp = await window.cc.transaction(async (ctx) => {
        return await ctx.generateKeyPackage(credential)
    });

    return new Uint8Array(await kp.serialize());
}

export async function addClient() {
    const { ConversationId, KeyPackage } = await import("./corecrypto.js");
    const [cId, kp] = arguments;
    const conversationId = await ConversationId.create(Uint8Array.from(Object.values(cId)));
    const keyPackage = await KeyPackage.create(Uint8Array.from(Object.values(kp)));

    if (!window.cc.conversationExists(conversationId)) {
        const credentials = await window.cc.findCredentials({ cipherSuite: window.cipherSuite, credentialType: window.credentialType });
        const credential = credentials[0]
        await window.cc.transaction(async (ctx) => {

            await ctx.createConversation(conversationId, credential)
        });
    }
    await window.cc.transaction((ctx) =>
        ctx.addClientsToConversation(conversationId, [keyPackage]));
}

export async function processWelcome() {
    const { Welcome } = await import("./corecrypto.js");
    const [welcome] = arguments;
    const welcomeMessage = await Welcome.create(Uint8Array.from(Object.values(welcome)));

    const id = await window.cc.transaction((ctx) =>
        ctx.processWelcomeMessage(welcomeMessage));
    return new Uint8Array(await id.copyBytes());
}

export async function encryptMessage() {
    const { ConversationId } = await import("./corecrypto.js");
    const [cId, cleartext] = arguments;
    const conversationId = await ConversationId.create(Uint8Array.from(Object.values(cId)));
    const message = Uint8Array.from(Object.values(cleartext));

    return new Uint8Array(await window.cc.transaction((ctx) =>
        ctx.encryptMessage(conversationId, message)));
}

export async function encryptTargetedMessage() {
    const { ClientId, ConversationId, DeviceId, TargetedMessagePolicy, Uuid } = await import("./corecrypto.js");
    const [cId, recipientBytes, policyName, cleartext] = arguments;
    const conversationId = await ConversationId.create(Uint8Array.from(Object.values(cId)));
    const recipientString = new TextDecoder().decode(Uint8Array.from(Object.values(recipientBytes)));
    const [userId, deviceAndDomain] = recipientString.split(":");
    const [deviceId, domain] = deviceAndDomain.split("@");
    const recipient = await ClientId.create(await Uuid.create(userId), await DeviceId.fromHexString(deviceId), domain);
    const policy = policyName === "transient" ? TargetedMessagePolicy.Transient : TargetedMessagePolicy.Persisted;
    const message = Uint8Array.from(Object.values(cleartext));

    return new Uint8Array(await window.cc.transaction((ctx) =>
        ctx.encryptTargetedMessage(conversationId, recipient, policy, message)));
}

export async function encryptTransientMessage() {
    const { ConversationId } = await import("./corecrypto.js");
    const [cId, cleartext] = arguments;
    const conversationId = await ConversationId.create(Uint8Array.from(Object.values(cId)));
    const message = Uint8Array.from(Object.values(cleartext));

    return new Uint8Array(await window.cc.transaction((ctx) =>
        ctx.encryptTransientMessage(conversationId, message)));
}

export async function decryptMessage() {
    const { ConversationId, DecryptedMessage, DecryptionOutcome } = await import("./corecrypto.js");
    const [cId, encMessage] = arguments;
    const conversationId = await ConversationId.create(Uint8Array.from(Object.values(cId)));
    const encryptedMessage = Uint8Array.from(Object.values(encMessage));

    const outcomes = await window.cc.transaction((ctx) =>
        ctx.decryptMessage(conversationId, encryptedMessage)
    );
    if (outcomes.length !== 1) {
        throw new Error(`expected exactly one decryption outcome, but got ${outcomes.length}`);
    }
    const [outcome] = outcomes;
    if (!DecryptionOutcome.Decrypted.instanceOf(outcome)) {
        throw new Error(`expected a decrypted message, but got ${outcome.tag}`);
    }
    const decryptedMessage = outcome.inner.decryptedMessage;
    if (DecryptedMessage.ApplicationMessage.instanceOf(decryptedMessage)
        || DecryptedMessage.Transient.instanceOf(decryptedMessage)
        || DecryptedMessage.PersistedTargeted.instanceOf(decryptedMessage)
        || DecryptedMessage.TransientTargeted.instanceOf(decryptedMessage)) {
        return decryptedMessage.inner.plaintext;
    }
    return null;
}
