package org.fips.android

import org.json.JSONObject
import java.net.Inet6Address
import java.net.InetAddress

/** Single-peer demo only; the native session layer authenticates the source. */
object PhoneExitConfig {
    const val ENABLED = "phone_exit_enabled"
    const val PEER = "phone_exit_peer_npub"
    const val DEFAULT_ENABLED = false

    fun address(npub: String, resolve: (String) -> String = FipsNative::resolveNpub): String? =
        runCatching {
            require(npub.trim().startsWith("npub1"))
            val result = JSONObject(resolve(npub.trim()))
            require(!result.has("error"))
            val address = result.getString("address")
            require(address.contains(':') && !address.contains('%'))
            val ip = InetAddress.getByName(address)
            require(ip is Inet6Address && ip.address[0] == 0xfd.toByte())
            address
        }.getOrNull()

    fun append(config: JSONObject, enabled: Boolean, npub: String,
               resolve: (String) -> String = FipsNative::resolveNpub) {
        val peer = if (enabled) address(npub, resolve) else null
        // Fail closed on malformed stored preferences as well as UI input.
        config.put("phone_exit_enabled", enabled && peer != null)
        config.put("phone_exit_peer", peer ?: JSONObject.NULL)
    }
}
