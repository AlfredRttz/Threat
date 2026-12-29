package io.nekohasekai.sagernet.aether

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.system.Os
import io.nekohasekai.sagernet.ktx.Logs
import io.nekohasekai.sagernet.outbound.types.Aether
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.InflaterInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager
import org.json.JSONObject
import kotlin.concurrent.thread

class AetherService : Service() {

    companion object {
        const val ACTION_START = "io.nekohasekai.sagernet.aether.START"
        const val ACTION_STOP = "io.nekohasekai.sagernet.aether.STOP"

        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_PSIPHON = "psiphon"
        const val EXTRA_REGION = "region"
        const val EXTRA_PORT = "port"

        private const val CHANNEL_ID = "throne_aether_test"
        private const val NOTIF_ID = 7011
        private const val LOG_FILE_NAME = "alfredcore.log"
        private const val PSIPHON_OVERLAY =
            """{"DNSResolverAlternateServers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]}"""

        private val IP_PORT_REGEX = Regex("""\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b""")
        private val TOR_BOOTSTRAP_REGEX = Regex("""Bootstrapped\s+(\d+)%""")

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var statusText: String = "Stopped"
            private set

        private val lifecycleLock = Any()

        @Volatile
        private var activeProcess: java.lang.Process? = null

        private val activeAuxProcesses = ArrayList<java.lang.Process>()

        @Volatile
        private var currentSessionId: Long = 0L

        @Volatile
        private var psiphonTunnelEstablished: Boolean = false

        @Volatile
        private var masqueOuterConnected: Boolean = false

        @Volatile
        private var torBootstrapped: Boolean = false

        @Volatile
        private var shouldKeepAlive: Boolean = false

        @Volatile
        private var lastAppCtx: Context? = null

        @Volatile
        private var lastArgs: List<String>? = null

        @Volatile
        private var lastEnv: Map<String, String>? = null

        @Volatile
        private var lastWorkDir: File? = null

        @Volatile
        private var lastPort: Int = 10808

        @Volatile
        private var restartCount: Int = 0

        @Volatile
        private var logFile: File? = null

        private val logs = CopyOnWriteArrayList<String>()
        var onUpdate: (() -> Unit)? = null

        fun getLogText(filesDir: File? = null): String {
            if (filesDir != null) {
                val f = File(File(filesDir, "aether"), LOG_FILE_NAME)
                if (f.isFile && f.length() > 0L) {
                    return runCatching { f.readText().takeLast(8000) }.getOrDefault("")
                }
            }
            return logs.joinToString("\n")
        }

        private fun resetLogFile(workDir: File) {
            val f = File(workDir, LOG_FILE_NAME)
            logFile = f
            runCatching { f.writeText("") }
        }

        fun readKeysSummary(filesDir: File): String {
            val sb = StringBuilder()
            val aetherDir = File(filesDir, "aether")
            for (name in listOf("wg.json", "wg_inner.json", "masque.json", "masque_inner.json", "config.json")) {
                val f = File(aetherDir, name)
                if (f.isFile && f.length() > 0L) {
                    sb.append("=== aether/").append(name).append(" ===\n")
                    sb.append(f.readText().take(2000)).append("\n\n")
                }
            }
            val masqueDir = File(filesDir, "masque")
            for (name in listOf("masque.json", "masque_inner.json", "masque_tor.json")) {
                val f = File(masqueDir, name)
                if (f.isFile && f.length() > 0L) {
                    sb.append("=== masque/").append(name).append(" ===\n")
                    sb.append(f.readText().take(2000)).append("\n\n")
                }
            }
            return if (sb.isEmpty()) "No keys enrolled yet. Connect an Alfred / MASQUE profile once to auto-register keys." else sb.toString()
        }

        private fun appendLog(line: String) {
            when {
                line.contains("[alfredcore/psiphon] tunnel ESTABLISHED") -> {
                    psiphonTunnelEstablished = true
                    setStatus("Connected • 127.0.0.1:$lastPort")
                }
                line.contains("[alfredcore/gool] inner WARP established") -> {
                    setStatus("WARP×2 connected • 127.0.0.1:$lastPort")
                }
                line.contains("[alfredcore/wg] handshake established") -> {
                    setStatus("WARP connected • 127.0.0.1:$lastPort")
                }
                line.contains("[alfredcore/masque-h3] data-plane VERIFIED") -> {
                    setStatus("MASQUE H3 connected • 127.0.0.1:$lastPort")
                }
                line.contains("[alfredcore/masque-h2] data-plane VERIFIED") -> {
                    setStatus("MASQUE H2 connected • 127.0.0.1:$lastPort")
                }
                line.contains("[alfredcore/exit]") -> {
                    val summary = line.substringAfter("[alfredcore/exit]").trim()
                    if (summary.isNotEmpty()) setStatus("Connected ($summary)")
                }
                line.contains("[masque-outer] ") && line.contains("Connected to MASQUE server") -> {
                    masqueOuterConnected = true
                    setStatus("MASQUE outer ready • 127.0.0.1:$lastPort")
                }
                line.contains("Connected to MASQUE server") -> {
                    setStatus("MASQUE connected • 127.0.0.1:$lastPort")
                }
                line.contains("Bootstrapped 100%") -> {
                    torBootstrapped = true
                    setStatus("Tor ready • 127.0.0.1:$lastPort")
                }
                line.contains("Bootstrapped ") -> {
                    TOR_BOOTSTRAP_REGEX.find(line)?.let { m ->
                        setStatus("Tor bootstrapping ${m.groupValues[1]}%...")
                    }
                }
            }
            if (logs.size > 220) {
                repeat(40) { if (logs.isNotEmpty()) logs.removeAt(0) }
            }
            logs.add(line)
            logFile?.let { f -> runCatching { f.appendText(line + "\n") } }
            onUpdate?.invoke()
        }

        private fun setStatus(text: String) {
            statusText = text
            onUpdate?.invoke()
        }

        private fun ensurePrivateDir(dir: File): File {
            dir.mkdirs()
            runCatching { Os.chmod(dir.absolutePath, 448) } // 0700 required by Tor
                .onFailure {
                    runCatching {
                        dir.setReadable(false, false)
                        dir.setWritable(false, false)
                        dir.setExecutable(false, false)
                        dir.setReadable(true, true)
                        dir.setWritable(true, true)
                        dir.setExecutable(true, true)
                    }
                }
            return dir
        }

        private fun ensurePsiphonEntries(ctx: Context, workDir: File): File? {
            val entriesFile = File(workDir, "psiphon-servers.txt")
            if (entriesFile.isFile && entriesFile.length() > 100L) {
                val hasContent = runCatching { entriesFile.useLines { seq -> seq.any { it.trim().length > 20 } } }.getOrDefault(false)
                if (hasContent) return entriesFile
            }
            return runCatching {
                val packed = ctx.assets.open("psiphon_servers.dat").use { it.readBytes() }
                val jsonText = InflaterInputStream(ByteArrayInputStream(packed)).use { it.readBytes() }.toString(Charsets.UTF_8)
                val data = JSONObject(jsonText).getString("data")
                if (data.isBlank()) error("empty server list data")
                val tmp = File(workDir, "psiphon-servers.txt.tmp")
                tmp.writeText(data)
                if (!tmp.renameTo(entriesFile)) {
                    entriesFile.writeText(data)
                    tmp.delete()
                }
                entriesFile
            }.onFailure {
                Logs.w("aether: failed to unpack psiphon_servers.dat: ${it.message}")
            }.getOrNull()
        }

        private fun reapPidFile(workDir: File, fileName: String, needle: String) {
            val pidFile = File(workDir, fileName)
            if (!pidFile.isFile) return
            val pid = runCatching { pidFile.readText().trim().toInt() }.getOrNull()
            runCatching { pidFile.delete() }
            if (pid == null || pid <= 1 || pid == Process.myPid()) return
            val cmdlineFile = File("/proc/$pid/cmdline")
            if (!cmdlineFile.isFile) return
            val cmdline = runCatching { cmdlineFile.readText().lowercase() }.getOrDefault("")
            if (!cmdline.contains(needle.lowercase())) return
            Logs.i("aether: reaping stale $needle pid=$pid before reconnect")
            runCatching { Process.sendSignal(pid, 15) }
            val termDeadline = System.currentTimeMillis() + 1200L
            while (System.currentTimeMillis() < termDeadline && cmdlineFile.exists()) {
                runCatching { Thread.sleep(50) }
            }
            if (cmdlineFile.exists()) {
                runCatching { Process.sendSignal(pid, Process.SIGNAL_KILL) }
                val killDeadline = System.currentTimeMillis() + 500L
                while (System.currentTimeMillis() < killDeadline && cmdlineFile.exists()) {
                    runCatching { Thread.sleep(50) }
                }
            }
        }

        private fun extractProcessPid(proc: java.lang.Process): Long? = runCatching {
            val f = proc.javaClass.getDeclaredField("pid")
            f.isAccessible = true
            (f.get(proc) as? Number)?.toLong()
        }.getOrNull() ?: runCatching {
            (proc.javaClass.getMethod("pid").invoke(proc) as? Number)?.toLong()
        }.getOrNull()

        private fun writePidFile(workDir: File, fileName: String, proc: java.lang.Process) {
            extractProcessPid(proc)?.takeIf { it > 1L }?.let { pid ->
                runCatching { File(workDir, fileName).writeText(pid.toString()) }
            }
        }

        private fun reapStaleCorePids(workDir: File) {
            reapPidFile(workDir, "alfredcore.pid", "alfredcore")
            reapPidFile(workDir, "psiphon.pid", "psiphon")
            reapPidFile(workDir, "masque.pid", "libmasque")
            reapPidFile(workDir, "masque-outer.pid", "libmasque")
            reapPidFile(workDir, "masque-inner.pid", "libmasque")
            reapPidFile(workDir, "masque-tor.pid", "libmasque")
            reapPidFile(workDir, "tor.pid", "libtor")
            reapPidFile(workDir, "alfred-wg.pid", "alfredcore")
        }

        /** Keep usque (libmasque.so) config files isolated from AlfredCore v1.0.0's workDir/masque.json. */
        private fun masqueConfigDir(ctx: Context): File {
            val legacyDir = File(ctx.filesDir, "aether")
            val dir = File(ctx.filesDir, "masque").apply { mkdirs() }
            for (name in listOf("masque.json", "masque_inner.json", "masque_tor.json")) {
                val dst = File(dir, name)
                val src = File(legacyDir, name)
                if (!dst.exists() && src.isFile && src.length() > 50L) {
                    val isUsque = runCatching {
                        val j = JSONObject(src.readText())
                        j.has("private_key") && j.has("endpoint_pub_key")
                    }.getOrDefault(false)
                    if (isUsque) {
                        runCatching { src.copyTo(dst, overwrite = false) }
                    }
                }
            }
            return dir
        }

        private fun isPortOpen(port: Int, timeoutMs: Int = 150): Boolean = runCatching {
            Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), timeoutMs) }
        }.isSuccess

        private fun waitForPortsReleased(vararg ports: Int, maxWaitMs: Long = 2000L) {
            val deadline = System.currentTimeMillis() + maxWaitMs
            while (System.currentTimeMillis() < deadline) {
                if (ports.distinct().none { isPortOpen(it, 100) }) return
                runCatching { Thread.sleep(50) }
            }
        }

        private fun waitForPortBound(
            port: Int,
            procs: List<java.lang.Process>,
            timeoutMs: Long,
            label: String,
            filesDir: File,
        ) {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                if (procs.any { !it.isAlive }) {
                    val tail = getLogText(filesDir).lines().filter { it.isNotBlank() }.takeLast(4).joinToString(" | ")
                    stopNow()
                    throw IllegalStateException(
                        if (tail.isNotBlank()) "$label failed to start: $tail"
                        else "$label exited before binding 127.0.0.1:$port"
                    )
                }
                if (isPortOpen(port, 250)) return
                Thread.sleep(100)
            }
            stopNow()
            throw IllegalStateException("$label timed out binding 127.0.0.1:$port")
        }

        private fun secondaryPort(port: Int): Int = if (port >= 65535) port - 1 else port + 1

        private fun buildBaseEnv(ctx: Context, workDir: File): MutableMap<String, String> {
            val certDirs = listOf("/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts")
                .filter { File(it).isDirectory }
                .joinToString(":")
            return linkedMapOf<String, String>().apply {
                put("HOME", workDir.absolutePath)
                put("TMPDIR", ctx.cacheDir.absolutePath)
                if (certDirs.isNotEmpty()) put("SSL_CERT_DIR", certDirs)
            }
        }

        private fun buildEnv(ctx: Context, workDir: File, psiphonDir: File, overlayFile: File, psiphonBin: File): Map<String, String> {
            return buildBaseEnv(ctx, workDir).apply {
                put("PATTNG_AETHER_OWNER", Process.myPid().toString())
                put("ALFRED_PARENT_PID", Process.myPid().toString())
                put("PATTNG_AETHER_SESSION", "1")
                if (psiphonBin.exists()) {
                    put("ALFRED_PSIPHON_BIN", psiphonBin.absolutePath)
                    put("AETHER_PSIPHON_BIN", psiphonBin.absolutePath)
                }
                put("AETHER_PSIPHON_CONFIG", overlayFile.absolutePath)
                put("AETHER_PSIPHON_DIR", psiphonDir.absolutePath)
                put("AETHER_CONFIG", File(workDir, "config.json").absolutePath)
                put("AETHER_MASQUE_CONFIG", File(workDir, "masque.json").absolutePath)
                put("AETHER_WG_CONFIG", File(workDir, "wg.json").absolutePath)
            }
        }

        private fun spawnAuxProcess(
            args: List<String>,
            workDir: File,
            envMap: Map<String, String>,
            tag: String,
            sessionId: Long,
        ): java.lang.Process {
            val pb = ProcessBuilder(args).directory(workDir).redirectErrorStream(true)
            pb.environment().putAll(envMap)
            val proc = pb.start()
            writePidFile(workDir, "$tag.pid", proc)
            synchronized(lifecycleLock) {
                if (sessionId == currentSessionId) {
                    activeAuxProcesses.add(proc)
                    isRunning = true
                }
            }
            appendLog("[$tag] starting: ${args.drop(1).joinToString(" ")}")
            thread(name = "alfred-$tag-log-$sessionId", isDaemon = true) {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val s = "[$tag] ${line.orEmpty()}"
                            appendLog(s)
                            Logs.i("aether: $s")
                        }
                    }
                    val code = proc.waitFor()
                    appendLog("[$tag] exited with code $code")
                } catch (e: Exception) {
                    appendLog("[$tag] log error: ${e.message}")
                } finally {
                    val deadSession = synchronized(lifecycleLock) {
                        activeAuxProcesses.remove(proc)
                        if (sessionId == currentSessionId && activeAuxProcesses.isEmpty() && activeProcess == null) {
                            isRunning = false
                            true
                        } else {
                            false
                        }
                    }
                    if (deadSession) setStatus("Stopped")
                }
            }
            return proc
        }

        private fun ensureMasqueRegistered(
            masqueBin: File,
            cfgFile: File,
            workDir: File,
            envMap: Map<String, String>,
            tag: String,
            timeoutMs: Long,
        ) {
            if (cfgFile.isFile && cfgFile.length() > 50L) {
                val valid = runCatching {
                    val j = JSONObject(cfgFile.readText())
                    j.has("private_key") && j.has("endpoint_pub_key")
                }.getOrDefault(false)
                if (valid) return
            }
            setStatus("Registering MASQUE key ($tag)...")
            appendLog("[$tag] registering Cloudflare MASQUE device key -> ${cfgFile.name}")
            val args = listOf(masqueBin.absolutePath, "-c", cfgFile.absolutePath, "register", "--accept-tos")
            val pb = ProcessBuilder(args).directory(workDir).redirectErrorStream(true)
            pb.environment().putAll(envMap)
            val proc = pb.start()
            val readerThread = thread(name = "alfred-$tag-reg", isDaemon = true) {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val s = "[$tag/reg] ${line.orEmpty()}"
                            appendLog(s)
                            Logs.i("aether: $s")
                        }
                    }
                }
            }
            val finished = waitForProcess(proc, timeoutMs)
            if (!finished) {
                runCatching { proc.destroyForcibly() }
                readerThread.join(500)
                throw IllegalStateException("MASQUE registration timed out ($tag). Check internet or try WARP/Tor.")
            }
            readerThread.join(1000)
            val code = runCatching { proc.exitValue() }.getOrDefault(-1)
            if (code != 0 || !cfgFile.isFile || cfgFile.length() < 50L) {
                val tail = logs.takeLast(4).joinToString(" | ")
                throw IllegalStateException("MASQUE registration failed ($tag, code=$code): $tail")
            }
        }

        private fun prepareMasqueRunConfig(
            cfgFile: File,
            useHttp2: Boolean,
            customHost: String,
        ): File {
            val host = customHost.trim().removePrefix("[").removeSuffix("]")
            if (host.isBlank()) return cfgFile
            val runFile = File(cfgFile.parentFile, "${cfgFile.nameWithoutExtension}.run.json")
            val json = JSONObject(cfgFile.readText())
            val isV6 = host.contains(':')
            val key = when {
                useHttp2 && isV6 -> "endpoint_h2_v6"
                useHttp2 -> "endpoint_h2_v4"
                isV6 -> "endpoint_v6"
                else -> "endpoint_v4"
            }
            json.put(key, host)
            runFile.writeText(json.toString(2))
            return runFile
        }

        private fun buildMasqueArgs(
            masqueBin: File,
            cfgFile: File,
            bindPort: Int,
            useHttp2: Boolean,
            sni: String,
            connectPort: Int,
        ): List<String> = mutableListOf(
            masqueBin.absolutePath,
            "-c", cfgFile.absolutePath,
            "socks",
            "-b", "127.0.0.1",
            "-p", bindPort.toString(),
            "-P", (if (connectPort in 1..65535) connectPort else 443).toString(),
            "--always-reconnect",
            "--reconnect-delay", "2s",
            "--udp-timeout", "60s",
        ).apply {
            if (useHttp2) add("--http2")
            if (sni.isNotBlank()) addAll(listOf("-s", sni.trim()))
        }

        private fun writeTorConfig(
            ctx: Context,
            workDir: File,
            torPort: Int,
            upstreamSocksPort: Int? = null,
        ): File {
            val torDir = ensurePrivateDir(File(ctx.filesDir, "tor"))
            val cacheDir = ensurePrivateDir(File(ctx.cacheDir, "tor-cache"))
            val torrc = File(workDir, "torrc")
            val sb = StringBuilder().apply {
                appendLine("SocksPort 127.0.0.1:$torPort PreferSOCKSNoAuth")
                appendLine("DataDirectory ${torDir.absolutePath}")
                appendLine("CacheDirectory ${cacheDir.absolutePath}")
                appendLine("AvoidDiskWrites 1")
                appendLine("HardwareAccel 1")
                appendLine("UseMicrodescriptors 1")
                appendLine("ClientOnly 1")
                appendLine("NumEntryGuards 4")
                appendLine("KeepalivePeriod 45")
                appendLine("CircuitBuildTimeout 20")
                appendLine("LearnCircuitBuildTimeout 1")
                appendLine("MaxClientCircuitsPending 48")
                appendLine("ConnectionPadding 1")
                appendLine("ClientUseIPv6 0")
                appendLine("Log notice stdout")
                if (upstreamSocksPort != null) {
                    appendLine("Socks5Proxy 127.0.0.1:$upstreamSocksPort")
                }
            }
            torrc.writeText(sb.toString())
            return torrc
        }

        private fun startMasqueOrTorProfile(ctx: Context, aether: Aether) {
            stopNow()
            logs.clear()

            val proto = aether.normalizedProtocol()
            val port = aether.localPort.takeIf { it in 1024..65535 } ?: 10808
            val outerPort = secondaryPort(port)
            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val masqueBin = File(nativeDir, "libmasque.so")
            val torBin = File(nativeDir, "libtor.so")
            val coreBin = File(nativeDir, "libalfredcore.so")
            val workDir = File(ctx.filesDir, "aether").apply { mkdirs() }
            val masqueDir = masqueConfigDir(ctx)
            reapStaleCorePids(workDir)
            resetLogFile(workDir)

            val sessionId = synchronized(lifecycleLock) {
                lastAppCtx = ctx.applicationContext
                lastWorkDir = workDir
                lastPort = port
                masqueOuterConnected = false
                torBootstrapped = false
                psiphonTunnelEstablished = false
                shouldKeepAlive = true
                ++currentSessionId
            }

            waitForPortsReleased(port, outerPort)
            val baseEnv = buildBaseEnv(ctx, workDir)

            when (proto) {
                "masque-h3", "masque-h2" -> {
                    if (!masqueBin.exists()) error("libmasque.so missing at ${masqueBin.absolutePath}")
                    val useH2 = proto == "masque-h2"
                    val cfgFile = File(masqueDir, "masque.json")
                    ensureMasqueRegistered(masqueBin, cfgFile, workDir, baseEnv, "masque", 45_000L)
                    val runCfg = prepareMasqueRunConfig(cfgFile, useH2, aether.server)
                    val args = buildMasqueArgs(masqueBin, runCfg, port, useH2, aether.masqueSni, aether.serverPort)
                    val proc = spawnAuxProcess(args, workDir, baseEnv, "masque", sessionId)
                    waitForPortBound(port, listOf(proc), 20_000L, "MASQUE", ctx.filesDir)
                    setStatus("Ready • MASQUE ${if (useH2) "H2" else "H3"} • 127.0.0.1:$port")
                }

                "masque-in-masque" -> {
                    if (!masqueBin.exists()) error("libmasque.so missing at ${masqueBin.absolutePath}")
                    val outerCfg = File(masqueDir, "masque.json")
                    val innerCfg = File(masqueDir, "masque_inner.json")
                    ensureMasqueRegistered(masqueBin, outerCfg, workDir, baseEnv, "masque-outer", 45_000L)
                    val outerRunCfg = prepareMasqueRunConfig(outerCfg, true, aether.server)
                    val outerArgs = buildMasqueArgs(masqueBin, outerRunCfg, outerPort, true, aether.masqueSni, aether.serverPort)
                    val outerProc = spawnAuxProcess(outerArgs, workDir, baseEnv, "masque-outer", sessionId)
                    waitForPortBound(outerPort, listOf(outerProc), 20_000L, "MASQUE outer", ctx.filesDir)

                    if (!innerCfg.isFile || innerCfg.length() < 50L) {
                        setStatus("Waiting for outer MASQUE handshake...")
                        val deadline = System.currentTimeMillis() + 30_000L
                        while (System.currentTimeMillis() < deadline && outerProc.isAlive && !masqueOuterConnected) {
                            Thread.sleep(150)
                        }
                        if (!outerProc.isAlive) {
                            stopNow()
                            throw IllegalStateException("MASQUE outer exited before inner registration")
                        }
                    }

                    val innerEnv = LinkedHashMap(baseEnv).apply {
                        put("UPSTREAM_SOCKS", "127.0.0.1:$outerPort")
                        put("HTTPS_PROXY", "socks5://127.0.0.1:$outerPort")
                        put("HTTP_PROXY", "socks5://127.0.0.1:$outerPort")
                        put("NO_PROXY", "localhost,127.0.0.1")
                    }
                    ensureMasqueRegistered(masqueBin, innerCfg, workDir, innerEnv, "masque-inner", 60_000L)
                    val innerArgs = buildMasqueArgs(masqueBin, innerCfg, port, true, aether.masqueSni, 443)
                    val innerProc = spawnAuxProcess(innerArgs, workDir, innerEnv, "masque-inner", sessionId)
                    waitForPortBound(port, listOf(outerProc, innerProc), 20_000L, "MASQUE-in-MASQUE", ctx.filesDir)
                    setStatus("Ready • MASQUE×2 • 127.0.0.1:$port")
                }

                "tor-only" -> {
                    if (!torBin.exists()) error("libtor.so missing at ${torBin.absolutePath}")
                    val torrc = writeTorConfig(ctx, workDir, port, upstreamSocksPort = null)
                    val proc = spawnAuxProcess(listOf(torBin.absolutePath, "-f", torrc.absolutePath), workDir, baseEnv, "tor", sessionId)
                    waitForPortBound(port, listOf(proc), 20_000L, "Tor", ctx.filesDir)
                    setStatus("Tor bootstrapping • 127.0.0.1:$port")
                }

                "warp-in-tor" -> {
                    if (!coreBin.exists()) error("libalfredcore.so missing at ${coreBin.absolutePath}")
                    if (!torBin.exists()) error("libtor.so missing at ${torBin.absolutePath}")
                    val wgArgs = mutableListOf(
                        coreBin.absolutePath,
                        "--bind", "127.0.0.1:$outerPort",
                        "--work-dir", workDir.absolutePath,
                        "--protocol", "wg",
                        "--scan", aether.scanMode.ifEmpty { "turbo" },
                        "--ip", "both",
                        "--obfs", aether.obfsMode.ifEmpty { "auto" },
                        "--mtu", "1280",
                        "--log-level", "info",
                    )
                    if (aether.server.isNotBlank() && aether.serverPort in 1..65535 && aether.serverPort != 443) {
                        wgArgs.addAll(listOf("--peer", "${aether.server}:${aether.serverPort}"))
                    }
                    val wgEnv = buildBaseEnv(ctx, workDir).apply {
                        put("PATTNG_AETHER_OWNER", Process.myPid().toString())
                        put("ALFRED_PARENT_PID", Process.myPid().toString())
                        put("PATTNG_AETHER_SESSION", "1")
                        put("AETHER_CONFIG", File(workDir, "config.json").absolutePath)
                        put("AETHER_WG_CONFIG", File(workDir, "wg.json").absolutePath)
                    }
                    val wgProc = spawnAuxProcess(wgArgs, workDir, wgEnv, "alfred-wg", sessionId)
                    waitForPortBound(outerPort, listOf(wgProc), 25_000L, "Alfred WARP", ctx.filesDir)

                    val torrc = writeTorConfig(ctx, workDir, port, upstreamSocksPort = outerPort)
                    val torProc = spawnAuxProcess(listOf(torBin.absolutePath, "-f", torrc.absolutePath), workDir, baseEnv, "tor", sessionId)
                    waitForPortBound(port, listOf(wgProc, torProc), 20_000L, "WARP → Tor", ctx.filesDir)
                    setStatus("WARP → Tor bootstrapping • 127.0.0.1:$port")
                }

                "tor-warp" -> {
                    if (!torBin.exists()) error("libtor.so missing at ${torBin.absolutePath}")
                    if (!masqueBin.exists()) error("libmasque.so missing at ${masqueBin.absolutePath}")
                    val torrc = writeTorConfig(ctx, workDir, outerPort, upstreamSocksPort = null)
                    val torProc = spawnAuxProcess(listOf(torBin.absolutePath, "-f", torrc.absolutePath), workDir, baseEnv, "tor", sessionId)
                    waitForPortBound(outerPort, listOf(torProc), 20_000L, "Tor outer", ctx.filesDir)

                    val innerCfg = File(masqueDir, "masque_tor.json")
                    if (!innerCfg.isFile || innerCfg.length() < 50L) {
                        setStatus("Waiting for Tor bootstrap to register MASQUE...")
                        val deadline = System.currentTimeMillis() + 90_000L
                        while (System.currentTimeMillis() < deadline && torProc.isAlive && !torBootstrapped) {
                            Thread.sleep(250)
                        }
                        if (!torProc.isAlive) {
                            stopNow()
                            throw IllegalStateException("Tor exited before bootstrapping")
                        }
                    }

                    val innerEnv = LinkedHashMap(baseEnv).apply {
                        put("UPSTREAM_SOCKS", "127.0.0.1:$outerPort")
                        put("HTTPS_PROXY", "socks5://127.0.0.1:$outerPort")
                        put("HTTP_PROXY", "socks5://127.0.0.1:$outerPort")
                        put("NO_PROXY", "localhost,127.0.0.1")
                    }
                    ensureMasqueRegistered(masqueBin, innerCfg, workDir, innerEnv, "masque-tor", 90_000L)
                    val innerRunCfg = prepareMasqueRunConfig(innerCfg, true, aether.server)
                    val masqueArgs = buildMasqueArgs(masqueBin, innerRunCfg, port, true, aether.masqueSni, aether.serverPort)
                    val masqueProc = spawnAuxProcess(masqueArgs, workDir, innerEnv, "masque-tor", sessionId)
                    waitForPortBound(port, listOf(torProc, masqueProc), 20_000L, "Tor → MASQUE H2", ctx.filesDir)
                    setStatus("Ready • Tor → MASQUE H2 • 127.0.0.1:$port")
                }

                else -> error("Unsupported MASQUE/Tor protocol: $proto")
            }
        }

        private fun launchCoreProcess(
            ctx: Context,
            protocol: String,
            psiphon: String,
            region: String,
            scanMode: String,
            port: Int,
            peerHost: String = "",
            peerPort: Int = 0,
            obfsMode: String = "auto",
            serverPubkey: String = "",
        ): java.lang.Process {
            stopNow()
            logs.clear()

            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val coreBin = File(nativeDir, "libalfredcore.so")
            val psiphonBin = File(nativeDir, "libpsiphon-tunnel-core.so")
            if (!coreBin.exists()) error("libalfredcore.so missing at ${coreBin.absolutePath}")
            if (psiphon != "off" && psiphon != "wow" && !psiphonBin.exists()) {
                error("libpsiphon-tunnel-core.so missing at ${psiphonBin.absolutePath}. Reinstall Threat APK or set Psiphon to Off / WARP-in-WARP.")
            }

            val workDir = File(ctx.filesDir, "aether").apply { mkdirs() }
            reapStaleCorePids(workDir)
            resetLogFile(workDir)
            val psiphonDir = File(ctx.filesDir, "psiphon").apply { mkdirs() }
            val overlayFile = File(workDir, "psiphon-overlay.json").apply {
                if (!isFile || readText() != PSIPHON_OVERLAY) writeText(PSIPHON_OVERLAY)
            }
            val entriesFile = if (psiphon == "chain" || psiphon == "only") ensurePsiphonEntries(ctx, workDir) else null

            // AlfredCore v1.0.0 CLI (boringtun 0.7 + smoltcp 0.12, UDP-probed NAT64 WARP-in-WARP,
            // official remote Psiphon server list with 26+ regions & region-change replay reset, held mixed listener).
            val dialsPsiphon = psiphon == "chain"
            val ownPort = if (dialsPsiphon) secondaryPort(port) else port
            // Ensure previous Alfred/Psiphon processes fully released local ports before rebinding.
            waitForPortsReleased(port, ownPort)
            val args = mutableListOf(
                coreBin.absolutePath,
                "--bind", "127.0.0.1:$ownPort",
                "--work-dir", workDir.absolutePath,
            )
            if (psiphon != "only") {
                val cleanProto = protocol.ifEmpty { "wg" }
                if (cleanProto.equals("alfred", ignoreCase = true) && serverPubkey.isBlank()) {
                    error("AlfredProto v2 requires your own VPS running alfredcore-server v0.9.8+ and its Server Public Key. For Cloudflare WARP, choose 'WireGuard Turbo (WARP)'.")
                }
                args.addAll(
                    listOf(
                        "--protocol", cleanProto,
                        "--scan", scanMode.ifEmpty { "turbo" },
                        "--ip", "both",
                        "--obfs", obfsMode.ifEmpty { "auto" },
                        "--mtu", "1280",
                    )
                )
                if (cleanProto.equals("alfred", ignoreCase = true) && serverPubkey.isNotBlank()) {
                    args.addAll(listOf("--server-pubkey", serverPubkey.trim()))
                }
                if (peerHost.isNotBlank() && peerPort in 1..65535) {
                    val isWg = cleanProto.equals("wg", ignoreCase = true) || cleanProto.equals("auto", ignoreCase = true)
                    if (peerPort == 443 && isWg) {
                        appendLog("Ignoring legacy TCP-only port 443 ($peerHost:$peerPort) for WireGuard; auto-racing UDP endpoints.")
                    } else {
                        args.addAll(listOf("--peer", "$peerHost:$peerPort"))
                    }
                }
            }
            when (psiphon) {
                "chain" -> {
                    args.add("--psiphon")
                    args.addAll(listOf("--psiphon-bind", "127.0.0.1:$port"))
                    args.addAll(listOf("--psiphon-mode", "auto"))
                    if (region.isNotBlank() && region != "AUTO") {
                        args.addAll(listOf("--psiphon-region", region.trim().uppercase()))
                    }
                    if (entriesFile != null) {
                        args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                    }
                }
                "wow" -> {
                    args.add("--wow")
                }
                "only" -> {
                    args.add("--psiphon-only")
                    args.addAll(listOf("--psiphon-mode", "auto"))
                    if (region.isNotBlank() && region != "AUTO") {
                        args.addAll(listOf("--psiphon-region", region.trim().uppercase()))
                    }
                    if (entriesFile != null) {
                        args.addAll(listOf("--psiphon-server-entries", entriesFile.absolutePath))
                    }
                }
            }
            args.addAll(listOf("--log-level", "info"))

            val envMap = buildEnv(ctx, workDir, psiphonDir, overlayFile, psiphonBin)
            return synchronized(lifecycleLock) {
                lastAppCtx = ctx.applicationContext
                lastArgs = args.toList()
                lastEnv = envMap
                lastWorkDir = workDir
                lastPort = port
                restartCount = 0
                psiphonTunnelEstablished = false
                shouldKeepAlive = true
                val sessionId = ++currentSessionId
                spawnSupervised(args, workDir, envMap, port, sessionId)
            }
        }

        private fun spawnSupervised(
            args: List<String>,
            workDir: File,
            envMap: Map<String, String>,
            port: Int,
            sessionId: Long,
        ): java.lang.Process {
            val pb = ProcessBuilder(args).directory(workDir).redirectErrorStream(true)
            pb.environment().putAll(envMap)

            val startedAt = System.currentTimeMillis()
            val proc = pb.start()
            writePidFile(workDir, "alfredcore.pid", proc)
            activeProcess = proc
            isRunning = true
            setStatus("Running • 127.0.0.1:$port")
            appendLog("Starting: ${args.drop(1).joinToString(" ")}")

            thread(name = "alfred-core-log-$sessionId", isDaemon = true) {
                try {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val s = line ?: ""
                            appendLog(s)
                            Logs.i("aether: $s")
                        }
                    }
                    val code = proc.waitFor()
                    appendLog("Process exited with code $code")
                } catch (e: Exception) {
                    appendLog("Log reader error: ${e.message}")
                } finally {
                    val shouldRestart = synchronized(lifecycleLock) {
                        if (sessionId == currentSessionId && activeProcess === proc) {
                            activeProcess = null
                            isRunning = false
                            shouldKeepAlive
                        } else {
                            false
                        }
                    }
                    if (shouldRestart) {
                        val uptime = System.currentTimeMillis() - startedAt
                        if (uptime > 30_000L) restartCount = 0
                        val delayMs = when (restartCount++) {
                            0 -> 1_000L
                            1 -> 2_000L
                            2 -> 4_000L
                            else -> 8_000L
                        }
                        setStatus("Restarting • 127.0.0.1:$port...")
                        appendLog("Alfred exited unexpectedly; auto-restarting in ${delayMs / 1000}s")
                        runCatching { Thread.sleep(delayMs) }
                        synchronized(lifecycleLock) {
                            val rArgs = lastArgs
                            val rEnv = lastEnv
                            val rDir = lastWorkDir
                            if (sessionId == currentSessionId && shouldKeepAlive && rArgs != null && rEnv != null && rDir != null) {
                                runCatching { spawnSupervised(rArgs, rDir, rEnv, lastPort, sessionId) }
                                    .onFailure { appendLog("Auto-restart failed: ${it.message}") }
                            }
                        }
                    } else if (sessionId == currentSessionId) {
                        setStatus("Stopped")
                    }
                }
            }
            return proc
        }

        /** Called automatically by ProxyInstance.init() when connecting a native Alfred / MASQUE / Tor profile. */
        fun startForProfile(ctx: Context, aether: Aether) {
            if (aether.isSeparateFromPsiphon()) {
                startMasqueOrTorProfile(ctx, aether)
                return
            }
            val port = aether.localPort.takeIf { it in 1024..65535 } ?: 10808
            val ownPort = if (aether.psiphonMode == "chain") secondaryPort(port) else port
            val myProc = launchCoreProcess(
                ctx = ctx,
                protocol = aether.protocol,
                psiphon = aether.psiphonMode,
                region = aether.psiphonRegion,
                scanMode = aether.scanMode,
                port = port,
                peerHost = aether.server,
                peerPort = aether.serverPort,
                obfsMode = aether.obfsMode,
                serverPubkey = aether.serverPubkey,
            )
            val timeoutMs = if (aether.psiphonMode == "wow") 45_000L else 25_000L
            val deadline = System.currentTimeMillis() + timeoutMs
            setStatus("Waiting for 127.0.0.1:$port...")
            var portsReady = false
            while (System.currentTimeMillis() < deadline && myProc.isAlive && activeProcess === myProc) {
                val mainOk = isPortOpen(port, 250)
                val wgOk = (ownPort == port) || isPortOpen(ownPort, 250)
                if (mainOk && wgOk) {
                    portsReady = true
                    break
                }
                Thread.sleep(100)
            }
            if (portsReady && myProc.isAlive && activeProcess === myProc) {
                setStatus("Ready • 127.0.0.1:$port")
                return
            }
            if (!myProc.isAlive) {
                val tail = getLogText(ctx.filesDir).lines().filter { it.isNotBlank() }.takeLast(4).joinToString(" | ")
                stopNow()
                Logs.w("aether: process exited before binding 127.0.0.1:$port: $tail")
                throw IllegalStateException(
                    if (tail.isNotBlank()) "Alfred failed to start: $tail"
                    else "Alfred exited before binding 127.0.0.1:$port"
                )
            } else {
                Logs.w("aether: timed out waiting for 127.0.0.1:$port")
                stopNow()
                throw IllegalStateException("Alfred timed out binding 127.0.0.1:$port")
            }
        }

        private fun waitForProcess(proc: java.lang.Process, timeoutMs: Long): Boolean {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                return runCatching { proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            }
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                try {
                    proc.exitValue()
                    return true
                } catch (_: IllegalThreadStateException) {
                    Thread.sleep(50)
                }
            }
            return false
        }

        /** Called automatically by ProxyInstance.init() when UDP-over-AlfredCore is enabled alongside VLESS/Workers/etc. */
        fun startUdpSidecar(ctx: Context, port: Int, mode: String) {
            val cleanMode = if (mode == "wow") "wow" else "off"
            launchCoreProcess(
                ctx = ctx,
                protocol = "wg",
                psiphon = cleanMode,
                region = "",
                scanMode = "turbo",
                port = port,
                obfsMode = "auto",
            )
            val timeoutMs = if (cleanMode == "wow") 35_000L else 20_000L
            val deadline = System.currentTimeMillis() + timeoutMs
            setStatus("Starting UDP sidecar • 127.0.0.1:$port...")
            while (System.currentTimeMillis() < deadline && activeProcess?.isAlive == true) {
                if (isPortOpen(port, 250)) {
                    setStatus("UDP Sidecar Ready • 127.0.0.1:$port")
                    return
                }
                Thread.sleep(100)
            }
            if (activeProcess?.isAlive != true) {
                val tail = getLogText(ctx.filesDir).lines().filter { it.isNotBlank() }.takeLast(4).joinToString(" | ")
                stopNow()
                throw IllegalStateException(
                    if (tail.isNotBlank()) "Alfred UDP sidecar failed: $tail"
                    else "Alfred UDP sidecar exited before binding 127.0.0.1:$port"
                )
            } else {
                stopNow()
                throw IllegalStateException("Alfred UDP sidecar timed out binding 127.0.0.1:$port")
            }
        }

        /** Called automatically by ProxyInstance.close() when disconnecting. */
        fun stopNow() {
            val (p, aux, workDir) = synchronized(lifecycleLock) {
                shouldKeepAlive = false
                psiphonTunnelEstablished = false
                masqueOuterConnected = false
                torBootstrapped = false
                currentSessionId++
                val proc = activeProcess
                activeProcess = null
                val auxCopy = activeAuxProcesses.reversed()
                activeAuxProcesses.clear()
                isRunning = false
                val dir = lastWorkDir
                lastArgs = null
                lastEnv = null
                Triple(proc, auxCopy, dir)
            }
            for (ap in aux) {
                runCatching { ap.destroy() }
                if (!waitForProcess(ap, 2000L)) {
                    runCatching { ap.destroyForcibly() }
                    waitForProcess(ap, 500L)
                }
            }
            if (p != null) {
                runCatching { p.destroy() }
                val exited = waitForProcess(p, 2500L)
                if (!exited) {
                    runCatching { p.destroyForcibly() }
                    waitForProcess(p, 500L)
                }
            }
            if (p != null || aux.isNotEmpty()) {
                appendLog("Stopped Alfred / MASQUE / Tor process(es).")
            }
            if (workDir != null) {
                reapStaleCorePids(workDir)
            }
            setStatus("Stopped")
        }

        /** Scans Cloudflare MASQUE endpoints (QUIC VN probe for H3, TLS 1.3 + ALPN h2 probe for H2/MASQUE-in-MASQUE/Tor->MASQUE). */
        fun scanMasqueEndpoint(
            protocol: String,
            customSni: String,
            scanMode: String,
        ): Triple<String, Int, Long>? {
            val useQuic = protocol.equals("masque-h3", ignoreCase = true)
            val sni = customSni.trim().ifBlank { "consumer-masque.cloudflareclient.com" }
            val targetCount = when (scanMode.lowercase()) {
                "balanced" -> 48
                "thorough", "verified" -> 80
                else -> 28
            }
            val candidates = LinkedHashSet<String>().apply {
                addAll(
                    listOf(
                        "162.159.198.1", "162.159.198.2",
                        "162.159.197.1", "162.159.197.2",
                        "162.159.193.1", "162.159.193.2", "162.159.193.10",
                        "162.159.192.1", "162.159.192.10",
                        "162.159.195.1", "162.159.195.10",
                        "162.159.204.1",
                        "188.114.96.1", "188.114.97.1", "188.114.98.1", "188.114.99.1",
                    )
                )
                val prefixes = listOf(
                    "162.159.198.", "162.159.197.", "162.159.193.", "162.159.192.",
                    "162.159.195.", "162.159.204.",
                    "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
                )
                val rng = SecureRandom()
                var tries = 0
                while (size < targetCount && tries < targetCount * 6) {
                    tries++
                    val prefix = prefixes[rng.nextInt(prefixes.size)]
                    val last = 1 + rng.nextInt(250)
                    add("$prefix$last")
                }
            }.toList()

            val trustAnyForProbe = arrayOf<javax.net.ssl.TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val sslFactory = if (!useQuic) {
                SSLContext.getInstance("TLS").apply {
                    init(null, trustAnyForProbe, SecureRandom())
                }.socketFactory
            } else null

            val best = AtomicReference<Triple<String, Int, Long>?>(null)
            val pool = Executors.newFixedThreadPool(12)
            try {
                for (ip in candidates) {
                    pool.submit {
                        val rtt = if (useQuic) {
                            probeQuicVersionNeg(ip, 443, 1400)
                        } else {
                            probeMasqueTlsH2(sslFactory!!, ip, 443, sni, 2000)
                        } ?: return@submit
                        while (true) {
                            val cur = best.get()
                            if (cur != null && cur.third <= rtt) break
                            if (best.compareAndSet(cur, Triple(ip, 443, rtt))) break
                        }
                    }
                }
                pool.shutdown()
                pool.awaitTermination(15, TimeUnit.SECONDS)
            } finally {
                pool.shutdownNow()
            }
            return best.get()
        }

        private fun probeQuicVersionNeg(ip: String, port: Int, timeoutMs: Int): Long? {
            return runCatching {
                val pkt = ByteArray(1200)
                val rng = SecureRandom()
                pkt[0] = 0xC3.toByte() // long header
                pkt[1] = 0x0A; pkt[2] = 0x0A; pkt[3] = 0x0A; pkt[4] = 0x0A // GREASE version -> triggers VN reply
                pkt[5] = 8
                val dcid = ByteArray(8).also { rng.nextBytes(it) }
                System.arraycopy(dcid, 0, pkt, 6, 8)
                pkt[14] = 8
                val scid = ByteArray(8).also { rng.nextBytes(it) }
                System.arraycopy(scid, 0, pkt, 15, 8)
                DatagramSocket().use { sock ->
                    sock.soTimeout = timeoutMs
                    val target = InetAddress.getByName(ip)
                    val t0 = System.nanoTime()
                    sock.send(DatagramPacket(pkt, pkt.size, target, port))
                    val buf = ByteArray(2048)
                    val reply = DatagramPacket(buf, buf.size)
                    sock.receive(reply)
                    val rttMs = (System.nanoTime() - t0) / 1_000_000L
                    val isVn = reply.length >= 5 &&
                        (buf[0].toInt() and 0x80) != 0 &&
                        buf[1].toInt() == 0 && buf[2].toInt() == 0 && buf[3].toInt() == 0 && buf[4].toInt() == 0
                    if (isVn) rttMs else null
                }
            }.getOrNull()
        }

        // Ephemeral latency probe only: actual MASQUE connections run inside libmasque.so with ECDSA public-key pinning.
        private fun probeMasqueTlsH2(
            sslFactory: javax.net.ssl.SSLSocketFactory,
            ip: String,
            port: Int,
            sni: String,
            timeoutMs: Int,
        ): Long? {
            return runCatching {
                Socket().use { raw ->
                    val t0 = System.nanoTime()
                    raw.connect(InetSocketAddress(ip, port), timeoutMs)
                    raw.soTimeout = timeoutMs
                    (sslFactory.createSocket(raw, sni, port, true) as SSLSocket).use { tls ->
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                            val params = tls.sslParameters
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                params.applicationProtocols = arrayOf("h2")
                            }
                            runCatching { params.serverNames = listOf(SNIHostName(sni)) }
                            tls.sslParameters = params
                        }
                        tls.startHandshake()
                        val rttMs = (System.nanoTime() - t0) / 1_000_000L
                        val alpn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) tls.applicationProtocol else "h2"
                        if (alpn.isNullOrEmpty() || alpn == "h2") rttMs else null
                    }
                }
            }.getOrNull()
        }

        /** Runs a fast endpoint scan with libalfredcore.so (--scan-only) and returns the best IP:port. */
        fun scanEndpoint(ctx: Context, protocol: String, scanMode: String): Pair<String, Int>? {
            val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)
            val coreBin = File(nativeDir, "libalfredcore.so")
            if (!coreBin.exists()) return null
            val workDir = File(ctx.filesDir, "aether").apply { mkdirs() }
            val args = listOf(
                coreBin.absolutePath,
                "--work-dir", workDir.absolutePath,
                "--protocol", protocol.ifEmpty { "wg" },
                "--scan", scanMode.ifEmpty { "turbo" },
                "--ip", "v4",
                "--scan-only",
            )
            var found: Pair<String, Int>? = null
            val proc = try {
                ProcessBuilder(args)
                    .directory(workDir)
                    .redirectErrorStream(false)
                    .apply { environment().putAll(buildBaseEnv(ctx, workDir)) }
                    .start()
            } catch (_: Exception) {
                return null
            }
            try {
                val outBuf = StringBuilder()
                val outThread = thread(name = "alfredcore-scan-out", isDaemon = true) {
                    runCatching {
                        BufferedReader(InputStreamReader(proc.inputStream)).use { r ->
                            outBuf.append(r.readText())
                        }
                    }
                }
                val errThread = thread(name = "alfredcore-scan-err", isDaemon = true) {
                    runCatching {
                        BufferedReader(InputStreamReader(proc.errorStream)).use { r ->
                            while (r.readLine() != null) { /* drain stderr to prevent pipe deadlock */ }
                        }
                    }
                }
                val finished = waitForProcess(proc, 25_000L)
                if (!finished) {
                    runCatching { proc.destroyForcibly() }
                }
                outThread.join(1000)
                errThread.join(500)
                val m = IP_PORT_REGEX.find(outBuf.toString())
                if (m != null) {
                    val ip = m.groupValues[1]
                    val prt = m.groupValues[2].toIntOrNull() ?: 0
                    if (!ip.startsWith("127.") && !ip.startsWith("172.16.") && prt in 1..65535 && prt != 443) {
                        found = ip to prt
                    }
                }
            } finally {
                runCatching { proc.destroy() }
                runCatching { proc.destroyForcibly() }
            }
            return found
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopNow()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val protocol = intent.getStringExtra(EXTRA_PROTOCOL) ?: "wg"
                val psiphon = intent.getStringExtra(EXTRA_PSIPHON) ?: "chain"
                val region = intent.getStringExtra(EXTRA_REGION) ?: "AUTO"
                val port = intent.getIntExtra(EXTRA_PORT, 10808)
                startForegroundCompat("Running Alfred on 127.0.0.1:$port")
                if (Aether.isMasqueOrTorProtocol(protocol)) {
                    val entity = Aether().apply {
                        this.protocol = protocol
                        this.psiphonMode = "off"
                        this.localPort = port
                    }
                    runCatching { startMasqueOrTorProfile(this, entity) }
                        .onFailure { appendLog("Start failed: ${it.message}") }
                } else {
                    launchCoreProcess(this, protocol, psiphon, region, "turbo", port)
                }
                return START_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopNow()
        super.onDestroy()
    }

    private fun startForegroundCompat(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Alfred", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, io.nekohasekai.sagernet.ui.MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, AetherService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION") Notification.Builder(this)
        }
        val notif = builder
            .setSmallIcon(io.nekohasekai.sagernet.R.drawable.ic_throne_tile)
            .setContentTitle("Threat · Alfred")
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}
