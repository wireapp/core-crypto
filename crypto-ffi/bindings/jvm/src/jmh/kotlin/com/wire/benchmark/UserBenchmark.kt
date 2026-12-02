package com.wire.benchmark

import com.wire.crypto.ClientId
import com.wire.crypto.CoreCrypto
import kotlinx.coroutines.runBlocking
import org.openjdk.jmh.annotations.Level
import org.openjdk.jmh.annotations.Param
import org.openjdk.jmh.annotations.Scope
import org.openjdk.jmh.annotations.Setup
import org.openjdk.jmh.annotations.State
import org.openjdk.jmh.annotations.TearDown
import testutils.CcInitOptions
import testutils.DatabasesMark
import testutils.ccInit
import testutils.deleteDatabases
import testutils.genClientId
import testutils.markDatabases

@State(Scope.Thread)
open class UserBenchmark : CipherSuiteBenchmark() {
    @Param("1", "10", "100")
    var userCount: Int = 0

    // Users only provide key packages, so they're set up once per trial, and each invocation
    // takes fresh key packages from them.
    protected lateinit var users: List<User>
    private lateinit var usersDatabases: DatabasesMark

    @Setup(Level.Trial)
    fun createUsers() {
        runBlocking {
            users = List(userCount) {
                val id = genClientId()
                val options = CcInitOptions(CcInitOptions.Mode.WithBasicCredential(selectedCipherSuite), clientId = id)
                User(id, ccInit(options))
            }
        }
        usersDatabases = markDatabases()
    }

    // The benchmarks set up a conversation for every invocation. Keeping its databases open until
    // the end of the trial would pile up thousands of them.
    @TearDown(Level.Invocation)
    fun deleteInvocationDatabases() = deleteDatabases(since = usersDatabases)

    protected class User(val id: ClientId, val cc: CoreCrypto)
}
