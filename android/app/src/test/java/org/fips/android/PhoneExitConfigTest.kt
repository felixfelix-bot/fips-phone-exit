package org.fips.android

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PhoneExitConfigTest {
    private val resolve: (String) -> String = { """{"address":"fd12::1234"}""" }
    @Test fun defaultsOffWithoutResolving() {
        assertFalse(PhoneExitConfig.DEFAULT_ENABLED)
        val config = JSONObject()
        PhoneExitConfig.append(config, PhoneExitConfig.DEFAULT_ENABLED, "") { error("must not resolve") }
        assertFalse(config.getBoolean("phone_exit_enabled"))
        assertTrue(config.isNull("phone_exit_peer"))
    }
    @Test fun enabledSerializesNativeDerivedAddress() {
        val config = JSONObject()
        PhoneExitConfig.append(config, true, "npub1fixture", resolve)
        assertTrue(config.getBoolean("phone_exit_enabled"))
        assertEquals("fd12::1234", config.getString("phone_exit_peer"))
    }
    @Test fun invalidPreferencesFailClosed() {
        for (result in listOf("{}", "{\"error\":\"bad key\"}",
            "{\"address\":\"2001:db8::1\"}", "{\"address\":\"127.0.0.1\"}")) {
            val config = JSONObject()
            PhoneExitConfig.append(config, true, "npub1fixture") { result }
            assertFalse(config.getBoolean("phone_exit_enabled"))
            assertTrue(config.isNull("phone_exit_peer"))
        }
        assertNull(PhoneExitConfig.address("not a key", resolve))
    }
    @Test fun disablingRemovesOldPin() {
        val config = JSONObject()
        PhoneExitConfig.append(config, true, "npub1fixture", resolve)
        PhoneExitConfig.append(config, false, "npub1fixture", resolve)
        assertFalse(config.getBoolean("phone_exit_enabled"))
        assertTrue(config.isNull("phone_exit_peer"))
    }
    @Test fun updaterRejectsUpstreamBeforeNetwork() {
        try { Updater.check("0.0.0", "x86_64"); fail("updater must be disabled") }
        catch (expected: IllegalStateException) { assertTrue(expected.message!!.contains("disabled")) }
    }
}
