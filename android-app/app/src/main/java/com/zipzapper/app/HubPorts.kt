package com.zipzapper.app

object HubPorts {
    const val DEFAULT = 47821
    const val LEGACY = 5000
    val SCAN_PORTS = listOf(DEFAULT, LEGACY)

    fun isAllowed(port: Int): Boolean = port in SCAN_PORTS
}
