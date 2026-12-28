package io.nekohasekai.sagernet.outbound.common

/**
 * Shared parser/composer for Xray `streamSettings.sockopt.dialMode` backed by Throne's
 * original AlfredSni Go engine (plus backward-compatible `Decoy222`, `split`, `oob`, `ttl`).
 */
object XrayDialMode {
    const val MODE_DEFAULT = ""
    const val MODE_OFF = "off"
    const val MODE_AUTO = "auto"
    const val MODE_TTL = "ttl"
    const val MODE_SPLIT = "split"
    const val MODE_OOB = "oob"
    const val MODE_RAW_TTL = "raw_ttl"
    const val MODE_CUSTOM = "__custom__"

    const val DEFAULT_TTL = 6
    const val DEFAULT_SPLIT_DELAY_MS = 4

    data class Parsed(
        val mode: String = MODE_DEFAULT,
        val sni: String = "",
        val ttl: Int = DEFAULT_TTL,
        val splitDelayMs: Int = DEFAULT_SPLIT_DELAY_MS,
        val custom: String = "",
    )

    fun sanitizeSni(raw: String): String =
        raw.trim().lowercase().filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
            .trim('.')

    fun compose(
        mode: String,
        sni: String = "",
        ttl: Int = DEFAULT_TTL,
        splitDelayMs: Int = DEFAULT_SPLIT_DELAY_MS,
        custom: String = "",
    ): String {
        val cleanSni = sanitizeSni(sni)
        val clampedTtl = ttl.coerceIn(1, 32)
        val clampedDelay = splitDelayMs.coerceIn(0, 200)
        return when (mode) {
            MODE_DEFAULT -> ""
            MODE_OFF -> "off"
            MODE_AUTO -> if (cleanSni.isNotEmpty()) "alfredsni.auto.$cleanSni" else "alfredsni.auto"
            MODE_TTL -> if (cleanSni.isNotEmpty()) "alfredsni.ttl.$clampedTtl.$cleanSni" else "alfredsni.ttl.$clampedTtl"
            MODE_SPLIT -> if (clampedDelay == DEFAULT_SPLIT_DELAY_MS) "split" else "split.$clampedDelay"
            MODE_OOB -> "oob.0"
            MODE_RAW_TTL -> "ttl.$clampedTtl"
            MODE_CUSTOM -> custom.trim()
            else -> ""
        }
    }

    fun parse(raw: String): Parsed {
        val s = raw.trim()
        if (s.isEmpty()) return Parsed(mode = MODE_DEFAULT)
        val lower = s.lowercase()
        if (lower == "off" || lower == "direct" || lower == "none") return Parsed(mode = MODE_OFF)
        if (lower == "oob.0") return Parsed(mode = MODE_OOB)
        if (lower == "split") return Parsed(mode = MODE_SPLIT, splitDelayMs = DEFAULT_SPLIT_DELAY_MS)
        if (lower.startsWith("split.")) {
            val rest = s.substring("split.".length)
            val delay = rest.toIntOrNull()
            return if (delay != null && delay in 0..200) {
                Parsed(mode = MODE_SPLIT, splitDelayMs = delay)
            } else {
                Parsed(mode = MODE_CUSTOM, custom = s)
            }
        }
        if (lower.startsWith("ttl.")) {
            val rest = s.substring("ttl.".length)
            val n = rest.toIntOrNull()
            return if (n != null && n in 1..32) {
                Parsed(mode = MODE_RAW_TTL, ttl = n)
            } else {
                Parsed(mode = MODE_CUSTOM, custom = s)
            }
        }
        for (prefix in listOf("alfredsni", "mirage", "decoy222")) {
            if (lower == prefix) return Parsed(mode = MODE_AUTO)
            if (lower.startsWith("$prefix.")) {
                val rest = s.substring(prefix.length + 1)
                val parts = rest.split('.')
                if (parts.any { it.equals("embed", ignoreCase = true) }) {
                    return Parsed(mode = MODE_CUSTOM, custom = s)
                }
                if (parts[0].equals("auto", ignoreCase = true)) {
                    if (parts.size == 1) return Parsed(mode = MODE_AUTO)
                    val sni = parts.drop(1).joinToString(".")
                    return Parsed(mode = MODE_AUTO, sni = sni)
                }
                if (parts[0].equals("ttl", ignoreCase = true) && parts.size >= 2) {
                    val n = parts[1].toIntOrNull()
                    if (n != null && n in 1..32) {
                        val sni = if (parts.size > 2) parts.drop(2).joinToString(".") else ""
                        return Parsed(mode = MODE_TTL, sni = sni, ttl = n)
                    }
                }
                val fixedTtl = parts[0].toIntOrNull()
                if (fixedTtl != null && fixedTtl in 1..32) {
                    val sni = if (parts.size > 1) parts.drop(1).joinToString(".") else ""
                    return Parsed(mode = MODE_TTL, sni = sni, ttl = fixedTtl)
                }
                return Parsed(mode = MODE_AUTO, sni = rest)
            }
        }
        return Parsed(mode = MODE_CUSTOM, custom = s)
    }

    fun needsSni(mode: String): Boolean = mode == MODE_AUTO || mode == MODE_TTL
    fun needsTtl(mode: String): Boolean = mode == MODE_TTL || mode == MODE_RAW_TTL
    fun needsSplitDelay(mode: String): Boolean = mode == MODE_SPLIT
    fun needsCustom(mode: String): Boolean = mode == MODE_CUSTOM
}
