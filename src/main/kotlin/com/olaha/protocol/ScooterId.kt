package com.olaha.protocol

/**
 * Stable 16-byte identity of this scooter installation.
 *
 * The value is random per installation (see `docs/SECURITY_CONTRACT.md`,
 * "Device identities and QR") and is never derived from the vehicle VIN or
 * from any Home Assistant credential. It is persisted separately from the
 * Home Assistant API key / pairing code.
 */
class ScooterId(bytes: ByteArray) {
    val bytes: ByteArray = bytes.copyOf()

    init {
        require(this.bytes.size == LENGTH) {
            "scooter id must be $LENGTH bytes, got ${this.bytes.size}"
        }
    }

    fun toHex(): String = companionToHex(bytes)

    override fun equals(other: Any?): Boolean =
        other is ScooterId && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = toHex()

    companion object {
        const val LENGTH = 16

        fun fromHex(hex: String): ScooterId = ScooterId(companionFromHex(hex))

        fun random(): ScooterId {
            val bytes = ByteArray(LENGTH)
            java.security.SecureRandom().nextBytes(bytes)
            return ScooterId(bytes)
        }
    }
}

private const val HEX_DIGITS = "0123456789abcdef"

private fun companionToHex(bytes: ByteArray): String {
    val out = StringBuilder(bytes.size * 2)
    for (b in bytes) {
        val value = b.toInt() and 0xff
        out.append(HEX_DIGITS[value ushr 4]).append(HEX_DIGITS[value and 0x0f])
    }
    return out.toString()
}

private fun companionFromHex(hex: String): ByteArray {
    require(hex.length % 2 == 0) { "hex string must have an even length" }
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
        val high = Character.digit(hex[i * 2], 16)
        val low = Character.digit(hex[i * 2 + 1], 16)
        require(high >= 0 && low >= 0) { "invalid hex character at index ${i * 2}" }
        out[i] = ((high shl 4) or low).toByte()
    }
    return out
}
