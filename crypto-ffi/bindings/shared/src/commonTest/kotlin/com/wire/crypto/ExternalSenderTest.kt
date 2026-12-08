@file:Suppress("ktlint:standard:no-wildcard-imports", "WildcardImport")

package com.wire.crypto

import kotlinx.coroutines.test.runTest
import testutils.*
import kotlin.test.*

class ExternalSenderTest {
    @AfterTest
    fun deleteTestDatabases() = deleteDatabases()

    companion object {
        // A real Ed25519 public key, encoded as a JWK. Hardcoded because
        // `KeyPairGenerator.getInstance("Ed25519")` is unavailable on Android < API 33.
        private val FIXTURE_JWK =
            """{"kty":"OKP","crv":"Ed25519","x":"SN_PbU3M_gqC4ztSO0uagUZVabiXU1KVdRJF1ciRnnM"}""".toByteArray()
    }

    @Test
    fun parseJwk_produces_a_sender_usable_in_createConversation() = runTest {
        val externalSender = ExternalSender.parseJwk(FIXTURE_JWK)
        val alice = ccInit()
        val credentials = alice.findCredentials(
            cipherSuite = CIPHERSUITE_DEFAULT,
            credentialType = CREDENTIAL_TYPE_DEFAULT,
        )

        val id = genConversationId()
        val retrievedKey = alice.transaction { ctx ->
            ctx.createConversation(id, credentials.last(), externalSender)
            ctx.getExternalSender(id)
        }

        assertTrue(externalSender.sameAs(retrievedKey))
    }

    @Test
    fun parsePublicKey_accepts_the_bytes_produced_by_serialize() = runTest {
        val fromJwk = ExternalSender.parseJwk(FIXTURE_JWK)
        val fromBytes = ExternalSender.parsePublicKey(fromJwk.serialize(), SignatureScheme.ED25519)
        assertTrue(fromBytes.sameAs(fromJwk))
    }

    @Test
    fun parseJwk_rejects_malformed_bytes() = runTest {
        assertFailsWith<CoreCryptoException> {
            ExternalSender.parseJwk(byteArrayOf(0, 1, 2, 3))
        }
    }
}
