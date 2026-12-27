package com.shieldguard.app.security

import java.io.IOException
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ThreatFeedVersionStoreTest {
    private class FakeRecords : ThreatFeedVersionRecords {
        var version: String? = null
        var mac: String? = null
        var keyExists = false
        var failWrite = false
        private val secret = "test-only-secret".toByteArray()

        override fun readVersion() = version
        override fun readMac() = mac
        override fun hasAuthenticationKey() = keyExists

        override fun authenticate(message: ByteArray): ByteArray {
            keyExists = true
            return MessageDigest.getInstance("SHA-256").digest(secret + message)
        }

        override fun write(version: String, mac: String): Boolean {
            if (failWrite) return false
            this.version = version
            this.mac = mac
            return true
        }
    }

    @Test fun startsAtZeroOnlyBeforeAnyKeystoreStateExists() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        assertEquals(0L, store.minimumAcceptedVersion())
    }

    @Test fun persistsAndAuthenticatesMonotonicHighWaterMark() {
        val store = ThreatFeedVersionStore(FakeRecords())
        store.advanceTo(12L)
        assertEquals(12L, store.minimumAcceptedVersion())
        assertThrows(IllegalArgumentException::class.java) { store.advanceTo(12L) }
        assertThrows(IllegalArgumentException::class.java) { store.advanceTo(11L) }
        store.advanceTo(13L)
        assertEquals(13L, store.minimumAcceptedVersion())
    }

    @Test fun rejectsModifiedVersionOrMac() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        store.advanceTo(12L)
        records.version = "2"
        assertThrows(IOException::class.java) { store.minimumAcceptedVersion() }
    }

    @Test fun rejectsNonCanonicalVersionTextEvenWhenNumericValueIsUnchanged() {
        listOf("+12", "012", "12 ").forEach { altered ->
            val records = FakeRecords()
            val store = ThreatFeedVersionStore(records)
            store.advanceTo(12L)
            records.version = altered
            assertThrows("Must reject modified textual representation: $altered",
                IOException::class.java) { store.minimumAcceptedVersion() }
        }
    }

    @Test fun rejectsNonCanonicalMacTextEvenWhenDecoderAcceptsIt() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        store.advanceTo(12L)
        val canonical = records.mac!!
        records.mac = canonical.trimEnd('=')
        assertThrows(IOException::class.java) { store.minimumAcceptedVersion() }
    }

    @Test fun rejectsModifiedAuthenticationMac() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        store.advanceTo(12L)
        records.mac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        assertThrows(IOException::class.java) { store.minimumAcceptedVersion() }
    }

    @Test fun refusesToSilentlyResetWhenKeystoreKeyExistsButRecordIsMissing() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        store.advanceTo(12L)
        records.version = null
        records.mac = null
        assertThrows(IOException::class.java) { store.minimumAcceptedVersion() }
    }

    @Test fun rejectsPartiallyDeletedRecord() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        store.advanceTo(12L)
        records.mac = null
        assertThrows(IOException::class.java) { store.minimumAcceptedVersion() }
    }

    @Test fun failedPersistenceIsNotReportedAsSuccessfulAdvance() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        records.failWrite = true
        assertThrows(IOException::class.java) { store.advanceTo(12L) }
        assertEquals(0L, records.version?.toLongOrNull() ?: 0L)
    }

    @Test fun rejectsNonPositiveVersionBeforePersistence() {
        val records = FakeRecords()
        val store = ThreatFeedVersionStore(records)
        assertThrows(IllegalArgumentException::class.java) { store.advanceTo(0L) }
        assertThrows(IllegalArgumentException::class.java) { store.advanceTo(-1L) }
    }
}
