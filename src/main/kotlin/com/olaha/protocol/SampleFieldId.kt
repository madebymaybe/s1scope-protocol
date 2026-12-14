package com.olaha.protocol

/**
 * Stable numeric field ids for sample payload v1.
 *
 * Ids are never reused or renamed. New signals take new ids and old phones
 * simply ignore ids they do not know. A field that disappears from a snapshot
 * is sent once as [FieldValue.Null] so the receiver can clear it.
 */
object SampleFieldId {
    const val BATTERY_PERCENT = 1
    const val BATTERY_HEALTH_PERCENT = 2
    const val SPEED_KMH = 3
    const val ODOMETER_KM = 4
    const val RANGE_KM = 5
    const val RANGE_ECO_KM = 6
    const val RANGE_SPORT_KM = 7
    const val PACK_VOLTAGE = 8
    const val BATTERY_CURRENT = 9
    const val CHARGING = 10
    const val CHARGING_POWER_W = 11
    const val CHARGING_RATE_PERCENT = 12
    const val CHARGER_PLUGGED_IN = 13
    const val LOCKED = 14
    const val SIDE_STAND_UP = 15
    const val VEHICLE_MODE = 16
    const val MOTOR_TEMPERATURE_C = 17
    const val CONTROLLER_TEMPERATURE_C = 18
    const val PACK_TEMPERATURE_C = 19
    const val PACK_TEMPERATURE_MIN_C = 20
    const val PACK_TEMPERATURE_MAX_C = 21
    const val PDU_TEMPERATURE_C = 22
    const val CELL_VOLTAGE_DELTA_MV = 23
    const val FRAMES_PER_SECOND = 24
    const val CONNECTED = 25
    const val TELEMETRY_STATUS = 26
}
