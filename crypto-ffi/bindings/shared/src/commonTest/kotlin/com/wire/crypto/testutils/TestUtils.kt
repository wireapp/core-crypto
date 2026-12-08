@file:Suppress("ktlint:standard:no-wildcard-imports", "WildcardImport")

package testutils

import com.wire.crypto.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.random.Random
import kotlin.random.nextULong
import kotlin.test.*
import kotlin.uuid.Uuid as KotlinUuid

suspend fun genDatabaseKey(): DatabaseKey = DatabaseKey(Random.nextBytes(32))

private fun uuidBytes(): ByteArray = KotlinUuid.random().toByteArray()

suspend fun genClientId(): ClientId {
    return ClientId(
        userId = Uuid(KotlinUuid.random().toString()),
        deviceId = DeviceId(Random.nextULong()),
        domain = "wire.com"
    )
}

suspend fun genConversationId(): ConversationId {
    return ConversationId(uuidBytes())
}

// Comparing the bytes works with either Kotlin bindings: with OxiKT's `async_delivery`, `equals` is
// Kotlin's default, and comparing by value takes a suspending `asyncEquals`.

/** Whether this is the same conversation ID as [other]. */
suspend fun ConversationId.sameAs(other: ConversationId): Boolean = copyBytes().contentEquals(other.copyBytes())

/** Whether this is the same external sender as [other]. */
suspend fun ExternalSender.sameAs(other: ExternalSender): Boolean = serialize().contentEquals(other.serialize())

/** Take the only decrypted message, failing unless there is exactly one outcome and it is a decryption. */
fun List<DecryptionOutcome>.singleDecrypted(): DecryptedMessage =
    assertIs<DecryptionOutcome.Decrypted>(single()).decryptedMessage

/** Take the reason the only message was rejected, failing unless there is exactly one outcome and it is a rejection. */
fun List<DecryptionOutcome>.singleRejected(): RejectionReason =
    assertIs<DecryptionOutcome.Rejected>(single()).rejectionReason

class LongRunningCallbacks : MlsTransport {
    val sendCommitStarted = CompletableDeferred<Unit>()
    val sendCommitExited = CompletableDeferred<Unit>()
    private val releaseCallbacks = CompletableDeferred<Unit>()

    fun release() {
        releaseCallbacks.complete(Unit)
    }

    override suspend fun sendCommitBundle(commitBundle: CommitBundle) {
        sendCommitStarted.complete(Unit)
        try {
            releaseCallbacks.await()
            fail("Expected sendCommitBundle to be cancelled")
        } catch (_: CancellationException) {
            sendCommitExited.complete(Unit)
        }
    }

    override suspend fun prepareForTransport(historySecret: HistorySecret): MlsTransportData {
        return "secret".encodeToByteArray()
    }
}

interface MockDeliveryService : MlsTransport {
    suspend fun getLatestCommitBundle(): CommitBundle

    suspend fun getLatestWelcome(): Welcome

    suspend fun getLatestCommit(): ByteArray
}

// We use a singleton to easily access the mocked provider
class MockMlsTransportSuccessProvider : MockDeliveryService {
    companion object {
        private val shared by lazy { MockMlsTransportSuccessProvider() }

        fun getInstance() = shared
    }

    private var latestCommitBundle: CommitBundle? = null

    override suspend fun sendCommitBundle(commitBundle: CommitBundle) {
        latestCommitBundle = commitBundle
    }

    override suspend fun prepareForTransport(historySecret: HistorySecret): MlsTransportData {
        return "secret".encodeToByteArray()
    }

    override suspend fun getLatestCommitBundle(): CommitBundle = latestCommitBundle!!

    override suspend fun getLatestWelcome(): Welcome = getLatestCommitBundle().welcome!!

    override suspend fun getLatestCommit(): ByteArray = getLatestCommitBundle().commit
}

class MockPkiEnvironmentHooks : PkiEnvironmentHooks {
    override suspend fun httpRequest(
        method: HttpMethod,
        url: String,
        headers: List<HttpHeader>,
        body: ByteArray
    ): HttpResponse {
        return HttpResponse(
            status = 200u,
            headers = emptyList(),
            body = ByteArray(0)
        )
    }

    override suspend fun authenticate(
        idp: String,
        keyAuth: String,
        acmeAud: String,
        acquisitionSnapshot: ByteArray
    ): String {
        return "mock-id-token"
    }

    override suspend fun getBackendNonce(): String {
        return "mock-backend-nonce"
    }

    override suspend fun fetchBackendAccessToken(
        dpop: String
    ): String {
        return "mock-backend-access-token"
    }
}

data class CcInitOptions(
    val mode: Mode = Mode.WithBasicCredential(),
    val clientId: ClientId? = null,
    val database: Database? = null,
    val withPkiEnvironment: Boolean = false,
) {
    sealed interface Mode {
        data object WithoutBasicCredential : Mode

        data class WithBasicCredential(
            val cipherSuite: CipherSuite = CIPHERSUITE_DEFAULT
        ) : Mode
    }
}

suspend fun ccInit(
    options: CcInitOptions = CcInitOptions()
): CoreCrypto {
    val db = options.database ?: newDatabase()
    val cc = newCoreCrypto(db)

    val clientId = options.clientId ?: genClientId()

    if (options.withPkiEnvironment) {
        val pkiEnvironment = newPkiEnvironment(MockPkiEnvironmentHooks(), db)
        cc.setPkiEnvironment(pkiEnvironment)
    }

    cc.transaction { ctx ->
        ctx.mlsInit(
            clientId,
            MockMlsTransportSuccessProvider.getInstance()
        )

        when (val mode = options.mode) {
            is CcInitOptions.Mode.WithBasicCredential -> {
                ctx.addCredential(
                    Credential.basic(
                        mode.cipherSuite,
                        clientId
                    )
                )
            }

            CcInitOptions.Mode.WithoutBasicCredential -> {
                // nothing
            }
        }
    }

    return cc
}

// The benchmarks create databases from several threads.
@OptIn(ExperimentalAtomicApi::class)
private val databaseDeletions = AtomicReference(emptyList<() -> Unit>())

@OptIn(ExperimentalAtomicApi::class)
private val closeBeforeDeleting = AtomicReference(emptyList<() -> Unit>())

@OptIn(ExperimentalAtomicApi::class)
private fun <T> AtomicReference<List<T>>.add(element: T) {
    while (true) {
        val elements = load()
        if (compareAndSet(elements, elements + element)) return
    }
}

@OptIn(ExperimentalAtomicApi::class)
private fun <T> AtomicReference<List<T>>.removeFrom(index: Int): List<T> {
    while (true) {
        val elements = load()
        if (compareAndSet(elements, elements.take(index))) return elements.drop(index)
    }
}

/**
 * Run [close] in [deleteDatabases], before the databases are deleted.
 *
 * A database stays open until everything that refers to it is closed, and Windows can't delete it
 * before.
 */
@OptIn(ExperimentalAtomicApi::class)
fun closeBeforeDeleting(close: () -> Unit) = closeBeforeDeleting.add(close)

@OptIn(ExperimentalAtomicApi::class)
suspend fun newDatabase(): Database {
    val location = databaseLocations.new("mls")
    databaseDeletions.add(location.delete)
    val key = genDatabaseKey()
    return openDatabase(location.path, key).also { closeBeforeDeleting(it::close) }
}

/** A [CoreCrypto] for [database], which [deleteDatabases] closes. */
suspend fun newCoreCrypto(database: Database): CoreCrypto = CoreCrypto(database).also { closeBeforeDeleting(it::close) }

/** A [PkiEnvironment] for [database], which [deleteDatabases] closes. */
suspend fun newPkiEnvironment(hooks: PkiEnvironmentHooks, database: Database): PkiEnvironment =
    PkiEnvironment.new(hooks, database).also { closeBeforeDeleting(it::close) }

/** The databases that exist at one point, so that [deleteDatabases] can keep them. */
class DatabasesMark internal constructor(internal val closes: Int, internal val deletions: Int)

/** Mark the databases that exist now. */
@OptIn(ExperimentalAtomicApi::class)
fun markDatabases() = DatabasesMark(closeBeforeDeleting.load().size, databaseDeletions.load().size)

/**
 * Close what refers to the databases [newDatabase] has created since [since], and delete them.
 *
 * Only call this once nothing uses those databases anymore.
 */
@OptIn(ExperimentalAtomicApi::class)
fun deleteDatabases(since: DatabasesMark = DatabasesMark(0, 0)) {
    closeBeforeDeleting.removeFrom(since.closes).asReversed().forEach { it() }
    databaseDeletions.removeFrom(since.deletions).forEach { it() }
}

suspend fun createConversation(cc: CoreCrypto): ConversationId {
    val conversationId = genConversationId()
    val credentialRef = cc.getCredentials().last()
    cc.transaction { ctx ->
        ctx.createConversation(conversationId, credentialRef)
    }
    return conversationId
}

suspend fun invite(cc1: CoreCrypto, cc2: CoreCrypto, conversationId: ConversationId): ConversationId {
    val kp = generateKeyPackage(cc2)
    cc1.transaction {
        it.addClientsToConversation(conversationId, listOf(kp))
    }
    val welcome = MockMlsTransportSuccessProvider.getInstance().getLatestWelcome()
    return cc2.transaction { ctx -> ctx.processWelcomeMessage(welcome) }
}

suspend fun generateKeyPackage(cc: CoreCrypto): KeyPackage {
    val credentialRef = cc.getCredentials().last()
    return cc.transaction { ctx ->
        ctx.generateKeyPackage(credentialRef)
    }
}

fun randomIdentifier(n: Int = 12): String {
    val charPool: List<Char> = ('a'..'z') + ('A'..'Z') + ('0'..'9')
    return (1..n)
        .map { Random.nextInt(0, charPool.size).let { index -> charPool[index] } }
        .joinToString("")
}
