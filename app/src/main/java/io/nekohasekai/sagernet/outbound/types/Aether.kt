package io.nekohasekai.sagernet.outbound.types

import io.nekohasekai.sagernet.outbound.BuildContext
import io.nekohasekai.sagernet.outbound.BuildResult
import io.nekohasekai.sagernet.outbound.Outbound
import io.nekohasekai.sagernet.outbound.SecurityInfo
import io.nekohasekai.sagernet.outbound.SecurityLevel
import io.nekohasekai.sagernet.outbound.json.JsonObject
import io.nekohasekai.sagernet.validation.Issue

/**
 * Native Alfred outbound supporting:
 * - WireGuard Turbo (WARP) & AlfredProto v2 (+ optional Psiphon / WARP-in-WARP) via libalfredcore.so
 * - MASQUE HTTP/3, HTTP/2 TLS 1.3, and MASQUE-in-MASQUE (PQ hybrid + ECDSA pin) via libmasque.so (usque v5.0.0 MIT)
 * - Tor only, WARP -> Tor, and Tor -> MASQUE H2 via libtor.so (Tor Expert Bundle 16.0.4 BSD-3-Clause)
 *
 * MASQUE and Tor modes are strictly separate from Psiphon (psiphonMode is forced to "off").
 */
class Aether : Outbound("aether") {
    @JvmField var protocol: String = "wg"          // wg, alfred, masque-h3, masque-h2, masque-in-masque, tor-only, warp-in-tor, tor-warp
    @JvmField var serverPubkey: String = ""        // X25519 base64 server pubkey (only for protocol="alfred")
    @JvmField var masqueSni: String = ""           // Optional TLS SNI override for MASQUE / Tor->MASQUE modes
    @JvmField var scanMode: String = "turbo"       // "turbo", "balanced", "thorough", "verified"
    @JvmField var psiphonMode: String = "chain"    // "chain", "wow", "only", "off" (always "off" for MASQUE/Tor)
    @JvmField var psiphonRegion: String = ""       // empty = All Regions (AUTO), or ISO code like "SE", "NL", "DE"
    @JvmField var obfsMode: String = "auto"        // "auto", "stun", "full", "mimic-quic", "off"
    @JvmField var localPort: Int = 10808

    fun normalizedProtocol(): String = when (val p = protocol.trim().lowercase()) {
        "", "wg" -> "wg"
        "masque" -> "masque-h2"
        else -> p
    }

    fun isMasqueMode(): Boolean = normalizedProtocol() in MASQUE_PROTOCOLS

    fun isTorMode(): Boolean = normalizedProtocol() in TOR_PROTOCOLS

    fun isSeparateFromPsiphon(): Boolean = isMasqueMode() || isTorMode()

    override fun parseFromJson(obj: JsonObject): Boolean {
        if (obj.isEmpty() || obj.string("type") != "aether") return false
        super.parseFromJson(obj)
        if (obj.contains("protocol")) protocol = obj.string("protocol").ifEmpty { "wg" }
        if (obj.contains("server_pubkey")) serverPubkey = obj.string("server_pubkey").trim()
        if (obj.contains("masque_sni")) masqueSni = obj.string("masque_sni").trim()
        if (obj.contains("scan_mode")) scanMode = obj.string("scan_mode").ifEmpty { "turbo" }
        if (obj.contains("psiphon_mode")) psiphonMode = obj.string("psiphon_mode").ifEmpty { "chain" }
        if (obj.contains("psiphon_region")) psiphonRegion = obj.string("psiphon_region").trim().uppercase()
        if (obj.contains("obfs_mode")) obfsMode = obj.string("obfs_mode").ifEmpty { "auto" }
        if (obj.contains("local_port")) localPort = obj.int("local_port").takeIf { it in 1024..65535 } ?: 10808
        if (isSeparateFromPsiphon()) {
            psiphonMode = "off"
            psiphonRegion = ""
        }
        return true
    }

    override fun exportToJson(): JsonObject {
        val obj = JsonObject()
        obj["type"] = "aether"
        obj.merge(baseExportToJson())
        val proto = protocol.ifEmpty { "wg" }
        obj["protocol"] = proto
        if (serverPubkey.isNotBlank()) obj["server_pubkey"] = serverPubkey.trim()
        if (masqueSni.isNotBlank()) obj["masque_sni"] = masqueSni.trim()
        obj["scan_mode"] = scanMode.ifEmpty { "turbo" }
        val effectivePsiphon = if (isSeparateFromPsiphon()) "off" else psiphonMode.ifEmpty { "chain" }
        obj["psiphon_mode"] = effectivePsiphon
        if (effectivePsiphon != "off" && psiphonRegion.isNotBlank()) {
            obj["psiphon_region"] = psiphonRegion.trim().uppercase()
        }
        obj["obfs_mode"] = obfsMode.ifEmpty { "auto" }
        obj["local_port"] = localPort.takeIf { it in 1024..65535 } ?: 10808
        return obj
    }

    override fun build(ctx: BuildContext): BuildResult {
        val port = localPort.takeIf { it in 1024..65535 } ?: 10808
        val obj = JsonObject()
        obj["type"] = "socks"
        obj["tag"] = name.ifEmpty { "proxy" }
        obj["server"] = "127.0.0.1"
        obj["server_port"] = port
        obj["version"] = "5"
        return BuildResult(obj)
    }

    override fun displayType(): String = when (normalizedProtocol()) {
        "masque-h3" -> "Alfred·MASQUE H3"
        "masque-h2" -> "Alfred·MASQUE H2"
        "masque-in-masque" -> "Alfred·MASQUE×2"
        "tor-only" -> "Alfred·Tor"
        "warp-in-tor" -> "Alfred·WARP→Tor"
        "tor-warp" -> "Alfred·Tor→MASQUE"
        else -> when (psiphonMode) {
            "only" -> "Alfred·Psiphon"
            "wow" -> "Alfred·WARP×2"
            "chain" -> "Alfred·${normalizedProtocol().uppercase()}+Psiphon"
            else -> "Alfred·${normalizedProtocol().uppercase()}"
        }
    }

    override fun displayAddress(): String {
        val proto = normalizedProtocol()
        return when (proto) {
            "tor-only" -> "Tor network (padded)"
            "warp-in-tor" -> {
                val base = if (server.isNotBlank() && serverPort > 0) "$server:$serverPort" else "auto-scan ($scanMode)"
                "$base → Tor"
            }
            "tor-warp" -> {
                val sni = masqueSni.trim()
                if (sni.isNotBlank()) "Tor → MASQUE H2 · $sni" else "Tor → MASQUE H2"
            }
            in MASQUE_PROTOCOLS -> {
                val ep = if (server.isNotBlank()) {
                    if (serverPort > 0) "$server:$serverPort" else server
                } else {
                    if (proto == "masque-h3") "Cloudflare QUIC" else "Cloudflare H2"
                }
                val sni = masqueSni.trim()
                if (sni.isNotBlank()) "$ep · $sni" else ep
            }
            else -> {
                val base = if (server.isNotBlank() && serverPort > 0) "$server:$serverPort" else "auto-scan ($scanMode)"
                val reg = psiphonRegion.trim().uppercase().ifEmpty { "ALL" }
                if (psiphonMode == "off" || psiphonMode == "wow") base else "$base · $reg"
            }
        }
    }

    override fun security(): SecurityInfo = when (normalizedProtocol()) {
        "masque-h3" -> SecurityInfo("MASQUE H3", "PQ TLS/QUIC", SecurityLevel.Secure)
        "masque-h2" -> SecurityInfo("MASQUE H2", "PQ TLS/TCP", SecurityLevel.Secure)
        "masque-in-masque" -> SecurityInfo("MASQUE×2", "Double PQ TLS", SecurityLevel.Secure)
        "tor-only" -> SecurityInfo("Tor", "Onion+Pad", SecurityLevel.Secure)
        "warp-in-tor" -> SecurityInfo("WARP→Tor", "WG+Onion", SecurityLevel.Secure)
        "tor-warp" -> SecurityInfo("Tor→MASQUE", "Onion+PQ TLS", SecurityLevel.Secure)
        else -> SecurityInfo(
            label = if (protocol == "alfred") "AlfredProto" else "WireGuard",
            transport = if (psiphonMode == "off") "WARP" else if (psiphonMode == "wow") "WARP×2" else "Psiphon",
            level = SecurityLevel.Secure,
        )
    }

    override fun serverAddressOptional(): Boolean = true

    override fun validate(issues: MutableList<Issue>, ctx: BuildContext) {
        // Endpoint address/port are optional: Alfred auto-scans WARP endpoints, usque uses Cloudflare defaults, and Tor uses directory authorities.
    }

    companion object {
        val MASQUE_PROTOCOLS = setOf("masque", "masque-h3", "masque-h2", "masque-in-masque")
        val TOR_PROTOCOLS = setOf("tor-only", "warp-in-tor", "tor-warp")

        fun isMasqueOrTorProtocol(proto: String?): Boolean {
            val p = proto?.trim()?.lowercase().orEmpty()
            return p in MASQUE_PROTOCOLS || p in TOR_PROTOCOLS
        }

        fun isMasqueProtocol(proto: String?): Boolean =
            proto?.trim()?.lowercase().orEmpty() in MASQUE_PROTOCOLS

        fun usesAlfredCore(proto: String?): Boolean {
            val p = proto?.trim()?.lowercase().orEmpty()
            return p.isEmpty() || p == "wg" || p == "alfred" || p == "warp-in-tor"
        }
    }
}
