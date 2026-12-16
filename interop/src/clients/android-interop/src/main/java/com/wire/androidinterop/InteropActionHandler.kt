package com.wire.androidinterop

import com.wire.crypto.ClientId
import com.wire.crypto.CommitBundle
import com.wire.crypto.ConversationId
import com.wire.crypto.CoreCrypto
import com.wire.crypto.Credential
import com.wire.crypto.DatabaseKey
import com.wire.crypto.DecryptedMessage
import com.wire.crypto.DecryptionOutcome
import com.wire.crypto.DeviceId
import com.wire.crypto.HistorySecret
import com.wire.crypto.KeyPackage
import com.wire.crypto.MlsTransport
import com.wire.crypto.MlsTransportData
import com.wire.crypto.TargetedMessagePolicy
import com.wire.crypto.Uuid
import com.wire.crypto.Welcome
import com.wire.crypto.cipherSuiteFromU16
import com.wire.crypto.openDatabase
import java.nio.file.Files
import java.security.SecureRandom
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random

class DummyTransport : MlsTransport {
    override suspend fun sendCommitBundle(commitBundle: CommitBundle) {
    }

    override suspend fun prepareForTransport(historySecret: HistorySecret): MlsTransportData {
        return historySecret.data
    }
}

class InteropActionHandler(val coreCrypto: CoreCrypto) {
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun handleAction(action: InteropAction): Result<String> {
        return when (action) {
            is InteropAction.MLS.InitMLS -> {
                val clientId = genClientId(String(action.clientId, Charsets.UTF_8), action.deviceId)
                coreCrypto.transaction({ context ->
                    context.mlsInit(
                        clientId = clientId,
                        transport = DummyTransport()
                    )

                    context.addCredential(
                        Credential.basic(
                            clientId = clientId,
                            cipherSuite = cipherSuiteFromU16(action.cipherSuite.toUShort())
                        )
                    )
                })

                return Result.success("MLS initialized")
            }

            is InteropAction.MLS.AddCredential -> {
                val clientId = coreCrypto.findCredentials().first().clientId()
                coreCrypto.transaction { context ->
                    context.addCredential(
                        Credential.basic(
                            clientId = clientId,
                            cipherSuite = cipherSuiteFromU16(action.cipherSuite.toUShort())
                        )
                    )
                }

                return Result.success("Credential added")
            }

            is InteropAction.MLS.AddClient -> {
                coreCrypto.transaction { context ->
                    context.addClientsToConversation(
                        ConversationId(action.conversationId),
                        keyPackages = listOf(
                            KeyPackage(action.keyPackage)
                        )
                    )
                }

                return Result.success("Client added")
            }

            is InteropAction.MLS.DecryptMessage -> {
                val outcomes = coreCrypto.transaction { context ->
                    context.decryptMessage(ConversationId(bytes = action.conversationId), action.message)
                }
                val outcome = outcomes.singleOrNull()
                    ?: return Result.failure(
                        IllegalStateException(
                            "expected exactly one decryption outcome, but got ${outcomes.size}"
                        )
                    )
                val decryptedMessage = (outcome as? DecryptionOutcome.Decrypted)?.decryptedMessage
                    ?: return Result.failure(IllegalStateException("expected a decrypted message, but got $outcome"))
                when (decryptedMessage) {
                    is DecryptedMessage.ApplicationMessage -> Result.success(Base64.Default.encode(decryptedMessage.plaintext))

                    is DecryptedMessage.Commit,
                    is DecryptedMessage.Reinit,
                    is DecryptedMessage.Proposal -> Result.success("decrypted protocol message")

                    is DecryptedMessage.Transient -> Result.success(Base64.Default.encode(decryptedMessage.plaintext))

                    is DecryptedMessage.PersistedTargeted -> Result.success(Base64.Default.encode(decryptedMessage.plaintext))

                    is DecryptedMessage.TransientTargeted -> Result.success(Base64.Default.encode(decryptedMessage.plaintext))
                }
            }

            is InteropAction.MLS.EncryptMessage -> {
                coreCrypto.transaction { context ->
                    context.encryptMessage(ConversationId(action.conversationId), action.message)
                }.let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.MLS.EncryptTargetedMessage -> {
                coreCrypto.transaction { context ->
                    context.encryptTargetedMessage(
                        ConversationId(action.conversationId),
                        clientIdFromBytes(action.recipient),
                        if (action.transient) TargetedMessagePolicy.TRANSIENT else TargetedMessagePolicy.PERSISTED,
                        action.message
                    )
                }.let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.MLS.EncryptTransientMessage -> {
                coreCrypto.transaction { context ->
                    context.encryptTransientMessage(ConversationId(action.conversationId), action.message)
                }.let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.MLS.GetKeyPackage -> {
                val credential = coreCrypto.findCredentials(
                    cipherSuite = cipherSuiteFromU16(action.cipherSuite.toUShort())
                ).first()
                coreCrypto.transaction { context ->
                    context.generateKeyPackage(credential, null)
                }.let {
                    Result.success(Base64.Default.encode(it.serialize()))
                }
            }

            is InteropAction.MLS.ProcessWelcome -> {
                coreCrypto.transaction { context ->
                    context.processWelcomeMessage(Welcome(action.welcome))
                }.let {
                    Result.success(Base64.Default.encode(it.copyBytes()))
                }
            }

            is InteropAction.Proteus.InitProteus -> {
                coreCrypto.transaction({ context ->
                    context.proteusInit()
                })

                return Result.success("Proteus initialized")
            }

            is InteropAction.Proteus.GetPrekey -> {
                coreCrypto.transaction({ context ->
                    context.proteusNewPrekey(action.id)
                }).let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.Proteus.SessionFromPrekey -> {
                coreCrypto.transaction { context ->
                    context.proteusSessionFromPrekey(
                        sessionId = action.sessionId,
                        prekey = action.prekey
                    )
                }
                Result.success("Session created")
            }

            is InteropAction.Proteus.SessionFromMessage -> {
                coreCrypto.transaction { context ->
                    context.proteusSessionFromMessage(
                        sessionId = action.sessionId,
                        envelope = action.message
                    )
                }.let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.Proteus.EncryptProteusMessage -> {
                coreCrypto.transaction({ context ->
                    context.proteusEncrypt(
                        sessionId = action.sessionId,
                        plaintext = action.message
                    )
                }).let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.Proteus.DecryptProteusMessage -> {
                coreCrypto.transaction { context ->
                    context.proteusDecrypt(
                        sessionId = action.sessionId,
                        ciphertext = action.message
                    )
                }.let {
                    Result.success(Base64.Default.encode(it))
                }
            }

            is InteropAction.Proteus.GetProteusFingerprint -> {
                coreCrypto.transaction { context ->
                    context.proteusFingerprint()
                }.let {
                    Result.success(it)
                }
            }
        }
    }

    companion object {
        private fun genDatabaseKey(): DatabaseKey {
            val bytes = ByteArray(32)
            val random = SecureRandom()
            random.nextBytes(bytes)
            return DatabaseKey(bytes)
        }

        private fun genClientId(userId: String, deviceId: String): ClientId {
            return ClientId(Uuid(userId), DeviceId(deviceId.toULong(16)), "wire.com")
        }

        private fun clientIdFromBytes(bytes: ByteArray): ClientId {
            val (userId, deviceAndDomain) = String(bytes, Charsets.UTF_8).split(":", limit = 2)
            val (deviceId, domain) = deviceAndDomain.split("@", limit = 2)
            return ClientId(Uuid(userId), DeviceId(deviceId.toULong(16)), domain)
        }

        private fun randomIdentifier(n: Int = 12): String {
            val charPool: List<Char> = ('a'..'z') + ('A'..'Z') + ('0'..'9')
            return (1..n)
                .map { Random.nextInt(0, charPool.size).let { charPool[it] } }
                .joinToString("")
        }

        suspend fun defaultCoreCryptoClient(): CoreCrypto {
            val root = Files.createTempDirectory("mls").toFile()
            val path = root.resolve("keystore-${randomIdentifier()}")
            val database = openDatabase(path.absolutePath, key = genDatabaseKey())

            return CoreCrypto(database)
        }
    }
}
