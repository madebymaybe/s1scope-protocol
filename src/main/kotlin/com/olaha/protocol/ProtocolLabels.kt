package com.olaha.protocol

/**
 * Domain-separation labels from docs/SECURITY_CONTRACT.md. Each label is the
 * first logical field of its transcript; never reuse a label for a different
 * purpose.
 */
object ProtocolLabels {
    const val PAIR_TOKEN = "ola-pair-token-v1"
    const val PAIR_KEY = "ola-pair-key-v1"
    const val SCOOTER_CONFIRM = "ola-scooter-confirm-v1"
    const val PHONE_CONFIRM = "ola-phone-confirm-v1"
    const val RELAY_AUTH = "ola-relay-auth-v1"
    const val BATCH = "ola-batch-v1"
    const val BATCH_KEY = "ola-batch-key-v1"
    const val LIVE_TELEMETRY = "ola-live-telemetry-v1"
    const val LIVE_TELEMETRY_KEY = "ola-live-telemetry-key-v1"
    const val HISTORY_BACKUP = "ola-history-backup-v1"
}
