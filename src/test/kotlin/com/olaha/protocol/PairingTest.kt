package com.olaha.protocol

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.AEADBadTagException
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PairingTest {
    private val crypto = SodiumCrypto()
    private val now = 1_800_000_000L
    private val tokenId = crypto.randomBytes(16)

    private fun newQr(token: ByteArray = crypto.randomBytes(16)) = PairingQr(
        host = "192.168.29.93",
        port = 8766,
        relayOrigin = "https://relay.example.com",
        relayId = crypto.randomBytes(16),
        relayPublicKey = crypto.randomBytes(32),
        scooterId = crypto.randomBytes(16),
        scooterPublicKey = crypto.x25519PublicKey(crypto.randomBytes(32)),
        token = token,
        expiresAtUnixSeconds = now + 60,
    )

    private class Phone(
        val id: ByteArray,
        val identityPrivate: ByteArray,
        val ephemeralPrivate: ByteArray,
    )

    private fun phone() = Phone(crypto.randomBytes(16), crypto.randomBytes(32), crypto.randomBytes(32))

    private fun phonePairing(qr: PairingQr, phone: Phone) =
        PhonePairing(qr, phone.identityPrivate, phone.id, phone.ephemeralPrivate, crypto)

    private fun seededStore(expiresAtUnixSeconds: Long = now + 60): InMemoryPairingTokenStore =
        InMemoryPairingTokenStore().apply {
            check(
                compareAndSet(
                    tokenId, null,
                    PairingTokenState(
                        status = PairingTokenStatus.UNUSED,
                        expiresAtUnixSeconds = expiresAtUnixSeconds,
                    ),
                ),
            )
        }

    private fun tamper(tag: ByteArray): ByteArray =
        tag.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }

    @Test
    fun completesHandshakeAndRegistersPhone() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(scooterPublicKey = crypto.x25519PublicKey(scooterIdentity))
        val phone = phone()
        val scooter = ScooterPairing(qr, scooterIdentity, now, crypto)
        val client = phonePairing(qr, phone)

        val challenge = scooter.start(client.start())
        val result = scooter.complete(client.handleChallenge(challenge))

        assertTrue(result.paired)
        assertEquals("", result.errorCode)
        val paired = assertNotNull(scooter.pairedPhone())
        assertContentEquals(phone.id, paired.phoneId)
        assertContentEquals(crypto.x25519PublicKey(phone.identityPrivate), paired.phoneIdentityPublicKey)
    }

    @Test
    fun rejectsWrongToken() {
        val qr = newQr()
        val otherQr = qr.copy(token = crypto.randomBytes(16))
        val phone = phone()
        val scooter = ScooterPairing(qr, crypto.randomBytes(32), now, crypto)
        val client = PhonePairing(otherQr, phone.identityPrivate, phone.id, phone.ephemeralPrivate, crypto)

        assertFailsWith<IllegalArgumentException> { scooter.start(client.start()) }
    }

    @Test
    fun rejectsTamperedChallenge() {
        val qr = newQr()
        val phone = phone()
        val scooter = ScooterPairing(qr, crypto.randomBytes(32), now, crypto)
        val client = phonePairing(qr, phone)
        val challenge = scooter.start(client.start())
        challenge.confirmationTag[0] = (challenge.confirmationTag[0].toInt() xor 1).toByte()

        assertFailsWith<AEADBadTagException> { client.handleChallenge(challenge) }
    }

    @Test
    fun rejectsExpiredQr() {
        val qr = newQr()
        val phone = phone()
        val scooter = ScooterPairing(qr, crypto.randomBytes(32), qr.expiresAtUnixSeconds, crypto)
        val client = phonePairing(qr, phone)

        assertFailsWith<IllegalArgumentException> { scooter.start(client.start()) }
    }

    @Test
    fun rejectsSecondCompletion() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(scooterPublicKey = crypto.x25519PublicKey(scooterIdentity))
        val phone = phone()
        val scooter = ScooterPairing(qr, scooterIdentity, now, crypto)
        val client = phonePairing(qr, phone)
        val complete = client.handleChallenge(scooter.start(client.start()))

        assertTrue(scooter.complete(complete).paired)
        assertEquals("already_used", scooter.complete(complete).errorCode)
    }

    @Test
    fun concurrentSessionsWithSameTokenOnlyOneSucceeds() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(scooterPublicKey = crypto.x25519PublicKey(scooterIdentity))
        val store = seededStore(qr.expiresAtUnixSeconds)
        val successes = AtomicInteger()
        val failures = AtomicInteger()
        val ready = CountDownLatch(2)
        val go = CountDownLatch(1)

        val workers = (0 until 2).map {
            thread {
                val phone = phone()
                val scooter = ScooterPairing(qr, scooterIdentity, now, crypto, tokenId, store)
                val client = phonePairing(qr, phone)
                ready.countDown()
                go.await()
                try {
                    val challenge = scooter.start(client.start())
                    if (scooter.complete(client.handleChallenge(challenge)).paired) {
                        successes.incrementAndGet()
                    } else {
                        failures.incrementAndGet()
                    }
                } catch (_: IllegalArgumentException) {
                    // Locked by the winner, or already consumed by it.
                    failures.incrementAndGet()
                }
            }
        }

        assertTrue(ready.await(10, TimeUnit.SECONDS))
        go.countDown()
        workers.forEach { it.join(10_000) }
        assertEquals(1, successes.get())
        assertEquals(1, failures.get())
    }

    @Test
    fun consumedTokenIsNeverResurrectedByANewSession() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(
            scooterPublicKey = crypto.x25519PublicKey(scooterIdentity),
            expiresAtUnixSeconds = now + 1_000,
        )
        val store = seededStore(qr.expiresAtUnixSeconds)
        val first = ScooterPairing(qr, scooterIdentity, now, crypto, tokenId, store, leaseSeconds = 10)
        val firstPhone = phone()
        val firstClient = phonePairing(qr, firstPhone)
        assertTrue(first.complete(firstClient.handleChallenge(first.start(firstClient.start()))).paired)

        // Long after the lease, and after the token's own expiry, a brand-new
        // session object sharing the store must still see a consumed token.
        val later = ScooterPairing(qr, scooterIdentity, now + 5_000, crypto, tokenId, store, leaseSeconds = 10)
        val laterPhone = phone()
        val laterClient = phonePairing(qr, laterPhone)
        val error = assertFailsWith<PairingTokenException> { later.start(laterClient.start()) }
        assertEquals(ScooterPairing.ERROR_ALREADY_USED, error.errorCode)
    }

    @Test
    fun expiredLeaseIsReclaimableAfterACrash() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(
            scooterPublicKey = crypto.x25519PublicKey(scooterIdentity),
            expiresAtUnixSeconds = now + 1_000,
        )
        val store = seededStore(qr.expiresAtUnixSeconds)
        val crashed = ScooterPairing(qr, scooterIdentity, now, crypto, tokenId, store, leaseSeconds = 10)
        val crashedPhone = phone()
        val crashedClient = phonePairing(qr, crashedPhone)
        crashed.start(crashedClient.start()) // Never completes: simulated crash.

        val recovered = ScooterPairing(qr, scooterIdentity, now + 11, crypto, tokenId, store, leaseSeconds = 10)
        val recoveredPhone = phone()
        val recoveredClient = phonePairing(qr, recoveredPhone)
        val challenge = recovered.start(recoveredClient.start())

        assertEquals(1, assertNotNull(store.get(tokenId)).attempts)
        assertTrue(recovered.complete(recoveredClient.handleChallenge(challenge)).paired)
    }

    @Test
    fun rejectsStartWhenTokenStateHasExpired() {
        val qr = newQr()
        val store = seededStore(expiresAtUnixSeconds = now)
        val phone = phone()
        val scooter = ScooterPairing(qr, crypto.randomBytes(32), now, crypto, tokenId, store)
        val client = phonePairing(qr, phone)

        val error = assertFailsWith<PairingTokenException> { scooter.start(client.start()) }
        assertEquals(ScooterPairing.ERROR_EXPIRED, error.errorCode)
    }

    @Test
    fun failedConfirmationKeepsTheTokenUsable() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(scooterPublicKey = crypto.x25519PublicKey(scooterIdentity))
        val store = seededStore(qr.expiresAtUnixSeconds)
        val phone = phone()
        val client = phonePairing(qr, phone)
        val scooter = ScooterPairing(qr, scooterIdentity, now, crypto, tokenId, store)

        val correct = client.handleChallenge(scooter.start(client.start()))
        assertEquals("invalid_confirmation", scooter.complete(correct.copy(confirmationTag = tamper(correct.confirmationTag))).errorCode)

        val state = assertNotNull(store.get(tokenId))
        assertEquals(PairingTokenStatus.UNUSED, state.status)
        assertEquals(1, state.attempts)

        val retry = ScooterPairing(qr, scooterIdentity, now, crypto, tokenId, store)
        val challenge = retry.start(client.start())
        assertTrue(retry.complete(client.handleChallenge(challenge)).paired)
    }

    @Test
    fun locksOutAfterFiveFailedConfirmations() {
        val scooterIdentity = crypto.randomBytes(32)
        val qr = newQr().copy(
            scooterPublicKey = crypto.x25519PublicKey(scooterIdentity),
            expiresAtUnixSeconds = now + 1_000,
        )
        val store = seededStore(qr.expiresAtUnixSeconds)
        val phone = phone()
        val client = phonePairing(qr, phone)
        val scooter = ScooterPairing(
            qr, scooterIdentity, now, crypto, tokenId, store,
            maxAttempts = 5, lockoutSeconds = 60, leaseSeconds = 30,
        )

        var lastCorrect: PairComplete? = null
        repeat(5) {
            val correct = client.handleChallenge(scooter.start(client.start()))
            lastCorrect = correct
            val result = scooter.complete(correct.copy(confirmationTag = tamper(correct.confirmationTag)))
            assertEquals("invalid_confirmation", result.errorCode)
        }

        val state = assertNotNull(store.get(tokenId))
        assertEquals(5, state.attempts)
        assertEquals(now + 60, state.lockedUntilUnixSeconds)

        val lockedStart = assertFailsWith<PairingTokenException> { scooter.start(client.start()) }
        assertEquals(ScooterPairing.ERROR_LOCKED, lockedStart.errorCode)
        // Even the correct confirmation tag is refused during the lockout.
        assertEquals(ScooterPairing.ERROR_LOCKED, scooter.complete(assertNotNull(lastCorrect)).errorCode)

        // After the cooldown a correct handshake succeeds again.
        val afterCooldown = ScooterPairing(
            qr, scooterIdentity, now + 61, crypto, tokenId, store,
            maxAttempts = 5, lockoutSeconds = 60, leaseSeconds = 30,
        )
        val challenge = afterCooldown.start(client.start())
        assertTrue(afterCooldown.complete(client.handleChallenge(challenge)).paired)
    }
}
