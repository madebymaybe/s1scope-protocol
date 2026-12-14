package com.olaha.protocol

/** Decodes a hexadecimal test-vector string into bytes. */
internal fun hex(value: String): ByteArray {
    require(value.length % 2 == 0) { "hex string must have an even number of digits" }
    return ByteArray(value.length / 2) {
        value.substring(it * 2, it * 2 + 2).toInt(16).toByte()
    }
}

/** Concatenates hexadecimal test-vector fragments. */
internal fun hexConcat(vararg fragments: String): ByteArray = hex(fragments.joinToString(""))
