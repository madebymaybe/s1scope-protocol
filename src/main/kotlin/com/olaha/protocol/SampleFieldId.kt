package com.olaha.protocol

/**
 * Stable numeric field ids for sample payloads.
 *
 * Ids are never reused or renamed. New signals take new ids and old receivers
 * simply ignore ids they do not know. A field that disappears from a snapshot
 * is sent once as [FieldValue.Null] so the receiver can clear it.
 *
 * Units are part of the definition and are always SI as normalized by the
 * head unit's `StateStore`: amperes (A), volts (V), degrees Celsius (C),
 * kilometres per hour, kilometres, and percent. There is no scaling on the
 * wire - a value is stored exactly as the source produced it.
 *
 * Ids 1..26 were defined by record schema v1. Ids 27+ were added in v2; the
 * wire layout did not change, only this registry grew.
 */
object SampleFieldId {
    // --- v1 registry (ids 1..26) -----------------------------------------
    const val BATTERY_PERCENT = 1
    const val BATTERY_HEALTH_PERCENT = 2
    const val SPEED_KMH = 3
    const val ODOMETER_KM = 4
    const val RANGE_KM = 5
    const val RANGE_ECO_KM = 6
    const val RANGE_SPORT_KM = 7
    const val PACK_VOLTAGE = 8

    /**
     * Battery-pack current in amperes. Positive while charging, negative
     * while discharging (the sign comes from the BMS frame).
     */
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

    /** Battery-pack temperature in degrees Celsius. */
    const val PACK_TEMPERATURE_C = 19
    const val PACK_TEMPERATURE_MIN_C = 20
    const val PACK_TEMPERATURE_MAX_C = 21
    const val PDU_TEMPERATURE_C = 22
    const val CELL_VOLTAGE_DELTA_MV = 23
    const val FRAMES_PER_SECOND = 24
    const val CONNECTED = 25
    const val TELEMETRY_STATUS = 26

    // --- v2 registry (ids 27+) -------------------------------------------
    // Added for SOH / remaining-capacity estimation. A sample taken before
    // these existed can never be backfilled, so they are recorded now.

    /** Charger output current in amperes (>= 0 while charging). */
    const val CHARGING_CURRENT_A = 27

    /** Lowest cell voltage in volts, when the BMS reports it. */
    const val CELL_VOLTAGE_MIN_V = 28

    /** Highest cell voltage in volts, when the BMS reports it. */
    const val CELL_VOLTAGE_MAX_V = 29

    /** Charger output voltage in volts, alongside [CHARGING_CURRENT_A]. */
    const val CHARGING_VOLTAGE_V = 30

    // --- v2 registry: location (ids 31+) ---------------------------------
    // Read-only GPS fixes from the head unit's LocationManager. Values are
    // recorded exactly as the platform reports them: the platform applies its
    // own coordinate offset, and the node does not "correct" it.
    //
    // Speed is deliberately not duplicated here: [SPEED_KMH] already carries
    // km/h and the node prefers the CAN speed, falling back to the GPS speed.

    /** WGS-84 latitude in decimal degrees, as reported by the platform. */
    const val LATITUDE_DEG = 31

    /** WGS-84 longitude in decimal degrees, as reported by the platform. */
    const val LONGITUDE_DEG = 32

    /** Horizontal accuracy radius in metres (`Location.getAccuracy`). */
    const val LOCATION_ACCURACY_M = 33

    /** Altitude in metres above the reference ellipsoid (`Location.getAltitude`). */
    const val LOCATION_ALTITUDE_M = 34

    /** Bearing in degrees clockwise from north, `0..<360` (`Location.getBearing`). */
    const val LOCATION_BEARING_DEG = 35
}
