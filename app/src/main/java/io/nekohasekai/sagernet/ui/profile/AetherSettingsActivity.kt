package io.nekohasekai.sagernet.ui.profile

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.preference.EditTextPreference
import androidx.preference.ListPreference
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import io.nekohasekai.sagernet.R
import io.nekohasekai.sagernet.aether.AetherService
import io.nekohasekai.sagernet.database.DataStore
import io.nekohasekai.sagernet.outbound.types.Aether
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AetherSettingsActivity : BindingSettingsActivity<Aether>() {

    companion object {
        const val EXTRA_DEFAULT_PROTOCOL = "defaultProtocol"
        const val EXTRA_DEFAULT_PSIPHON = "defaultPsiphon"
        const val EXTRA_DEFAULT_NAME = "defaultName"
    }

    override fun createEntity() = Aether().apply {
        val currentIntent = runCatching { intent }.getOrNull()
        if (currentIntent != null && currentIntent.getLongExtra(EXTRA_PROFILE_ID, 0L) == 0L) {
            currentIntent.getStringExtra(EXTRA_DEFAULT_PROTOCOL)?.takeIf { it.isNotBlank() }?.let {
                protocol = it
            }
            currentIntent.getStringExtra(EXTRA_DEFAULT_PSIPHON)?.takeIf { it.isNotBlank() }?.let {
                psiphonMode = it
            }
            currentIntent.getStringExtra(EXTRA_DEFAULT_NAME)?.takeIf { it.isNotBlank() }?.let {
                name = it
            }
            if (isSeparateFromPsiphon()) {
                psiphonMode = "off"
                psiphonRegion = ""
            }
        }
    }

    override val preferencesResource = R.xml.aether_preferences

    init {
        pbm.text("name")
        pbm.text("protocol")
        pbm.text("server")
        pbm.int("serverPort")
        pbm.text("masqueSni")
        pbm.text("serverPubkey")
        pbm.text("psiphonMode")
        pbm.text("psiphonRegion")
        pbm.text("obfsMode")
        pbm.text("scanMode")
        pbm.int("localPort")
    }

    override fun Aether.writeUnboundToCache() {
        val store = DataStore.profileCacheStore
        val proto = normalizedProtocol()
        store.putString("protocol", proto)
        store.putString("psiphonMode", if (isSeparateFromPsiphon()) "off" else psiphonMode.ifEmpty { "chain" })
        store.putString("obfsMode", obfsMode.ifEmpty { "auto" })
        store.putString("scanMode", scanMode.ifEmpty { "turbo" })
        if (localPort !in 1024..65535) store.putString("localPort", "10808")
        if (serverPort <= 0) store.putString("serverPort", "")
    }

    override fun Aether.readUnboundFromCache() {
        protocol = normalizedProtocol()
        if (isSeparateFromPsiphon()) {
            psiphonMode = "off"
            psiphonRegion = ""
        } else {
            psiphonMode = psiphonMode.ifEmpty { "chain" }
            psiphonRegion = psiphonRegion.trim().uppercase()
        }
        masqueSni = masqueSni.trim()
        obfsMode = obfsMode.ifEmpty { "auto" }
        scanMode = scanMode.ifEmpty { "turbo" }
        if (localPort !in 1024..65535) localPort = 10808
    }

    override fun PreferenceFragmentCompat.onPreferencesCreated() {
        numberInput("serverPort", "localPort")

        fun updateVisibility(rawProto: String) {
            val proto = if (rawProto == "masque") "masque-h2" else rawProto.ifEmpty { "wg" }
            val isSeparate = Aether.isMasqueOrTorProtocol(proto)
            val isMasque = Aether.isMasqueProtocol(proto)
            val usesAlfred = Aether.usesAlfredCore(proto)
            val canScan = proto != "tor-only"
            val hasEndpoint = proto != "tor-only"

            findPreference<Preference>("cat_psiphon")?.isVisible = !isSeparate
            findPreference<Preference>("masqueSni")?.isVisible = isMasque || proto == "tor-warp"
            findPreference<Preference>("serverPubkey")?.isVisible = proto == "alfred"
            findPreference<Preference>("server")?.isVisible = hasEndpoint
            findPreference<Preference>("serverPort")?.isVisible = hasEndpoint
            findPreference<Preference>("scan_endpoint")?.isVisible = canScan
            findPreference<Preference>("obfsMode")?.isVisible = usesAlfred
            findPreference<Preference>("scanMode")?.isVisible = canScan

            findPreference<EditTextPreference>("server")?.title = when {
                isMasque || proto == "tor-warp" -> "MASQUE Endpoint IP (optional — leave blank for Cloudflare default)"
                proto == "alfred" -> "VPS address (AlfredProto v2)"
                else -> "Address (optional — leave blank for auto-scan)"
            }
            findPreference<EditTextPreference>("serverPort")?.title = when {
                isMasque || proto == "tor-warp" -> "Port (optional — default 443)"
                else -> "Port"
            }
            findPreference<Preference>("scan_endpoint")?.apply {
                title = when {
                    proto == "masque-h3" -> "Scan MASQUE endpoint (QUIC/UDP)"
                    isMasque || proto == "tor-warp" -> "Scan MASQUE endpoint (HTTP/2 TLS)"
                    proto == "warp-in-tor" -> "Scan WARP endpoint (for WARP → Tor)"
                    else -> "Scan for endpoint"
                }
                summary = when {
                    proto == "masque-h3" -> "Probe Cloudflare QUIC endpoints (RFC 9000 VN) and fill fastest IP:443"
                    isMasque || proto == "tor-warp" -> "Probe Cloudflare TLS 1.3 + HTTP/2 endpoints and fill fastest IP:443"
                    else -> "Run Alfred endpoint scan and auto-fill address & port"
                }
            }

            if (isSeparate) {
                DataStore.profileCacheStore.putString("psiphonMode", "off")
                DataStore.profileCacheStore.putString("psiphonRegion", "")
                findPreference<ListPreference>("psiphonMode")?.value = "off"
                findPreference<EditTextPreference>("psiphonRegion")?.text = ""
            }
        }

        val protoPref = findPreference<ListPreference>("protocol")
        val initialProto = DataStore.profileCacheStore.getString("protocol")?.ifEmpty { "wg" } ?: "wg"
        updateVisibility(initialProto)
        protoPref?.setOnPreferenceChangeListener { _, newValue ->
            updateVisibility(newValue?.toString().orEmpty())
            true
        }

        findPreference<Preference>("scan_endpoint")?.setOnPreferenceClickListener { pref ->
            val store = DataStore.profileCacheStore
            val rawProto = store.getString("protocol")?.ifEmpty { "wg" } ?: "wg"
            val mode = store.getString("scanMode")?.ifEmpty { "turbo" } ?: "turbo"
            val masqueSni = store.getString("masqueSni").orEmpty()
            val isMasqueScan = Aether.isMasqueProtocol(rawProto) || rawProto == "tor-warp"
            pref.isEnabled = false
            pref.summary = if (isMasqueScan) {
                "Scanning Cloudflare MASQUE ($rawProto / $mode)..."
            } else {
                val scanProto = if (rawProto == "warp-in-tor") "wg" else rawProto
                "Scanning ($scanProto / $mode)..."
            }
            lifecycleScope.launch {
                val result: Triple<String, Int, Long?>? = withContext(Dispatchers.IO) {
                    if (isMasqueScan) {
                        AetherService.scanMasqueEndpoint(rawProto, masqueSni, mode)?.let { (h, p, rtt) ->
                            Triple(h, p, rtt)
                        }
                    } else {
                        val scanProto = if (rawProto == "warp-in-tor") "wg" else rawProto
                        AetherService.scanEndpoint(this@AetherSettingsActivity, scanProto, mode)?.let { (h, p) ->
                            Triple(h, p, null)
                        }
                    }
                }
                pref.isEnabled = true
                if (result != null) {
                    val (host, port, rtt) = result
                    store.putString("server", host)
                    store.putString("serverPort", port.toString())
                    findPreference<EditTextPreference>("server")?.text = host
                    findPreference<EditTextPreference>("serverPort")?.text = port.toString()
                    val label = if (rtt != null) "$host:$port (${rtt}ms)" else "$host:$port"
                    pref.summary = "Found: $label"
                    Toast.makeText(this@AetherSettingsActivity, "Found endpoint: $label", Toast.LENGTH_LONG).show()
                } else {
                    pref.summary = "No endpoint found (leave blank to auto-scan / use default)"
                    Toast.makeText(this@AetherSettingsActivity, "Scan found no endpoint", Toast.LENGTH_LONG).show()
                }
            }
            true
        }

        findPreference<Preference>("show_keys")?.setOnPreferenceClickListener {
            val keys = AetherService.readKeysSummary(filesDir)
            getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("Alfred Keys", keys))
            AlertDialog.Builder(this@AetherSettingsActivity)
                .setTitle("Alfred / MASQUE Keys (Copied)")
                .setMessage(keys)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            true
        }

        findPreference<Preference>("show_logs")?.setOnPreferenceClickListener {
            val logTxt = AetherService.getLogText(filesDir).ifBlank { "No Alfred / MASQUE / Tor logs yet. Connect the profile first." }
            getSystemService(ClipboardManager::class.java)
                ?.setPrimaryClip(ClipData.newPlainText("Alfred Logs", logTxt))
            AlertDialog.Builder(this@AetherSettingsActivity)
                .setTitle("Alfred / MASQUE / Tor Logs (Copied)")
                .setMessage(logTxt)
                .setPositiveButton(android.R.string.ok, null)
                .show()
            true
        }
    }
}
