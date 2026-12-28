package io.nekohasekai.sagernet.ui.profiles

import io.nekohasekai.sagernet.database.GroupRepo
import io.nekohasekai.sagernet.database.ProfileManager
import io.nekohasekai.sagernet.outbound.types.Custom

/**
 * Built-in serverless Xray full-config presets (no VPS, no MitM certificate, no external geo assets).
 * Each preset tries direct TCP first (with ClientHello record merging) and transparently falls back
 * to Fragment, OOB+split, or AlfredSni on timeout/reset.
 */
object ServerlessPresets {

    private data class Spec(
        val name: String,
        val fallbackDialMode: String,
        val directDialMode: String,
    )

    private val PRESETS = listOf(
        Spec(
            name = "Serverless (Auto → Fragment)",
            fallbackDialMode = "fallback.2000:frag",
            directDialMode = "frag",
        ),
        Spec(
            name = "Serverless (Auto → OOB)",
            fallbackDialMode = "fallback.2000:oob.0,0+split.43.30",
            directDialMode = "oob.0,0+split.43.30",
        ),
        Spec(
            name = "Serverless (Auto → AlfredSni)",
            fallbackDialMode = "fallback.2000:alfredsni.auto",
            directDialMode = "alfredsni.auto",
        ),
    )

    private const val PRIVATE_CIDRS_JSON =
        """["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10"]"""

    private const val CLOUDFLARE_CIDRS_JSON =
        """["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"]"""

    private const val DOMESTIC_DOMAINS_JSON =
        """["domain:ir", "domain:iran", "localhost"]"""

    private const val CLEAN_CF_IPS_JSON =
        """["2606:4700:4408::ac40:9bd1", "2a06:98c1:3122::", "2a06:98c1:3101::6812:202f", "2a06:98c1:3123::", "188.114.99.0"]"""

    private const val HAPPY_EYEBALLS_JSON =
        """{"tryDelayMs": 300, "prioritizeIPv6": true, "interleave": 4, "maxConcurrentTry": 16}"""

    /** Inserts any missing Serverless preset profiles into [groupId] and returns how many were added. */
    suspend fun ensureInGroup(groupId: Long): Int {
        val gid = if (groupId <= 0L) GroupRepo.currentId() else groupId
        val existingNames = ProfileManager.members(gid).mapNotNullTo(HashSet()) { it.name }
        val toAdd = PRESETS.filter { it.name !in existingNames }.map { spec ->
            Custom().apply {
                name = spec.name
                subtype = Custom.CUSTOM_XRAY_FULL_CONFIG
                config = buildJson(spec)
            }
        }
        if (toAdd.isEmpty()) return 0
        ProfileManager.addProfileBatch(toAdd, gid)
        return toAdd.size
    }

    private fun buildJson(spec: Spec): String = """
{
  "remarks": "${spec.name}",
  "log": {
    "loglevel": "warning",
    "dnsLog": false,
    "access": "none"
  },
  "policy": {
    "levels": {
      "0": {
        "uplinkOnly": 0,
        "downlinkOnly": 0
      },
      "12": {
        "uplinkOnly": 0,
        "downlinkOnly": 0,
        "connIdle": 12
      }
    }
  },
  "dns": {
    "hosts": {
      "cloudflare.redirect": $CLEAN_CF_IPS_JSON,
      "x.redirect": ["188.114.99.0"]
    },
    "servers": [
      {
        "tag": "domestic-dns",
        "address": "localhost",
        "domains": $DOMESTIC_DOMAINS_JSON,
        "timeoutMs": 5000,
        "finalQuery": true
      },
      {
        "tag": "remote-dns",
        "address": "https://cloudflare-dns.com/dns-query",
        "timeoutMs": 10000,
        "finalQuery": true
      }
    ],
    "queryStrategy": "UseIP",
    "useSystemHosts": true,
    "serveStale": true
  },
  "inbounds": [
    {
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "port": 10808,
      "protocol": "mixed",
      "sniffing": {
        "enabled": true,
        "destOverride": ["tls", "http", "quic"],
        "routeOnly": false
      },
      "settings": {
        "udp": true,
        "ip": "127.0.0.1"
      }
    }
  ],
  "outbounds": [
    {
      "tag": "block",
      "protocol": "blackhole"
    },
    {
      "tag": "dns-out",
      "protocol": "dns",
      "settings": {
        "userLevel": 12
      }
    },
    {
      "tag": "tcp-direct",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "tcpUserTimeout": 4000,
          "domainStrategy": "ForceIP",
          "happyEyeballs": $HAPPY_EYEBALLS_JSON
        }
      }
    },
    {
      "tag": "udp-direct",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "domainStrategy": "ForceIPv6v4"
        }
      }
    },
    {
      "tag": "tcp-bypass-try",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "dialMode": "${spec.fallbackDialMode}",
          "tcpUserTimeout": 4000,
          "domainStrategy": "ForceIP",
          "happyEyeballs": $HAPPY_EYEBALLS_JSON
        }
      }
    },
    {
      "tag": "tcp-cf-try",
      "protocol": "freedom",
      "settings": {
        "redirect": "cloudflare.redirect:0"
      },
      "streamSettings": {
        "sockopt": {
          "dialMode": "${spec.fallbackDialMode}",
          "tcpUserTimeout": 4000,
          "domainStrategy": "ForceIP",
          "happyEyeballs": $HAPPY_EYEBALLS_JSON
        }
      }
    },
    {
      "tag": "tcp-cf",
      "protocol": "freedom",
      "settings": {
        "redirect": "cloudflare.redirect:0"
      },
      "streamSettings": {
        "sockopt": {
          "dialMode": "${spec.directDialMode}",
          "tcpUserTimeout": 4000,
          "domainStrategy": "ForceIP",
          "happyEyeballs": $HAPPY_EYEBALLS_JSON
        }
      }
    },
    {
      "tag": "tcp-x",
      "protocol": "freedom",
      "settings": {
        "redirect": "x.redirect:0"
      },
      "streamSettings": {
        "sockopt": {
          "dialMode": "${spec.directDialMode}",
          "tcpUserTimeout": 4000,
          "domainStrategy": "ForceIP",
          "happyEyeballs": $HAPPY_EYEBALLS_JSON
        }
      }
    }
  ],
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
      {
        "outboundTag": "tcp-direct",
        "inboundTag": ["domestic-dns"],
        "network": "tcp"
      },
      {
        "outboundTag": "udp-direct",
        "inboundTag": ["domestic-dns"],
        "network": "udp"
      },
      {
        "outboundTag": "tcp-cf-try",
        "inboundTag": ["remote-dns"]
      },
      {
        "outboundTag": "dns-out",
        "port": 53
      },
      {
        "outboundTag": "block",
        "port": 853
      },
      {
        "outboundTag": "tcp-direct",
        "network": "tcp",
        "domain": $DOMESTIC_DOMAINS_JSON
      },
      {
        "outboundTag": "udp-direct",
        "network": "udp",
        "domain": $DOMESTIC_DOMAINS_JSON
      },
      {
        "outboundTag": "block",
        "ip": ["10.10.34.0/24", "2001:4188:2:600::/64"]
      },
      {
        "outboundTag": "tcp-direct",
        "network": "tcp",
        "ip": $PRIVATE_CIDRS_JSON
      },
      {
        "outboundTag": "udp-direct",
        "network": "udp",
        "ip": $PRIVATE_CIDRS_JSON
      },
      {
        "outboundTag": "block",
        "network": "udp",
        "protocol": ["quic"]
      },
      {
        "outboundTag": "block",
        "network": "udp",
        "port": "443"
      },
      {
        "outboundTag": "udp-direct",
        "network": "udp"
      },
      {
        "outboundTag": "tcp-x",
        "network": "tcp",
        "protocol": ["tls"],
        "domain": ["domain:x.com", "domain:t.co", "domain:twitter.com"],
        "ip": $CLOUDFLARE_CIDRS_JSON
      },
      {
        "outboundTag": "tcp-x",
        "network": "tcp",
        "port": "443,2053,2083,2087,2096,8443",
        "domain": ["domain:x.com", "domain:t.co", "domain:twitter.com"],
        "ip": $CLOUDFLARE_CIDRS_JSON
      },
      {
        "outboundTag": "tcp-cf",
        "network": "tcp",
        "protocol": ["tls"],
        "domain": ["domain:twimg.com", "full:cloudflare-ech.com"]
      },
      {
        "outboundTag": "tcp-cf",
        "network": "tcp",
        "port": "443,2053,2083,2087,2096,8443",
        "domain": ["domain:twimg.com", "full:cloudflare-ech.com"]
      },
      {
        "outboundTag": "tcp-cf-try",
        "network": "tcp",
        "protocol": ["tls"],
        "ip": $CLOUDFLARE_CIDRS_JSON
      },
      {
        "outboundTag": "tcp-cf-try",
        "network": "tcp",
        "port": "443,2053,2083,2087,2096,8443",
        "ip": $CLOUDFLARE_CIDRS_JSON
      },
      {
        "outboundTag": "tcp-bypass-try",
        "network": "tcp",
        "protocol": ["tls"]
      },
      {
        "outboundTag": "tcp-bypass-try",
        "network": "tcp",
        "port": "443"
      },
      {
        "outboundTag": "tcp-direct",
        "network": "tcp"
      },
      {
        "outboundTag": "block",
        "port": "0-65535"
      }
    ]
  }
}
""".trimIndent()
}
