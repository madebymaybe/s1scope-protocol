package com.olaha.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class RelayAuthTest {
    private fun hex(value: String): ByteArray =
        value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    @Test
    fun deterministicDeviceConfirmationVector() {
        val relayPrivate = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val devicePrivate = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val relayPublic = RelayAuth.publicKeyOf(relayPrivate)
        val nonce = hex("000102030405060708090a0b")
        val proof = RelayAuth.deviceConfirmation(
            role = RelayAuth.ROLE_SCOOTER,
            deviceId = hex("01020304"),
            devicePrivateKey = devicePrivate,
            relayId = hex("aabbccdd"),
            relayPublicKey = relayPublic,
            challenge = ByteArray(32) { 7 },
            nonce = nonce,
        )
        assertNotNull(proof)
        assertEquals(16, proof.second.size)
        assertEquals("9b38867f24b3abd1649bd3325685647a", proof.second.hex())
    }
}
