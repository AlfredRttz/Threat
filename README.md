<div align="center">

<img src=".github/images/threat-logo.png" width="128" alt="Threat logo">

# Threat v0.1.0

**High-stability multi-protocol Android VPN client — based on [ThroneForAndroid](https://github.com/throneproj/ThroneForAndroid) (`GPL-3.0`)**

[![Release](https://img.shields.io/github/v/release/AlfredRttz/Threat?style=flat-square&label=v0.1.0&color=5A3825)](https://github.com/AlfredRttz/Threat/releases/tag/v0.1.0)
[![License](https://img.shields.io/github/license/AlfredRttz/Threat?style=flat-square&color=6E7781)](LICENSE)

</div>

**Threat** (`io.reing.app`, formerly ReiNg) is an independent, actively customized Android proxy & VPN client built on top of `ThroneForAndroid` (`GPL-3.0`), tuned for restrictive networks and long-lived stability.

## Key Enhancements in Threat

- **Alfred Core (`v0.1.0`) integrated natively** (`libalfredcore.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`, plus `libpsiphon-tunnel-core.so` across all 3 ABIs):
  - Full all-protocol Psiphon compatibility with `45s/60s` watchdog recovery, 4-strike BoltDB reset, and `20s/5s` WireGuard probe tolerance.
  - `WARP-in-WARP` (`wow`), `STUN / WebRTC Decoy` (`stun`), `AlfredProto v2`, always-on UDP-over-WARP, watchdog auto-restart, and optional `Alfred` UDP pairing (`10819`) with QUIC reject for `VLESS`/`Workers`/`Trojan` TCP.
- **MASQUE (`usque v5.0.0`, `MIT`) — separate from Psiphon** (`libmasque.so` built in CI across all 3 ABIs with pure-stdlib RFC 1928 `UPSTREAM_SOCKS` chaining):
  - `MASQUE (HTTP/3 QUIC)` — Post-Quantum hybrid `X25519MLKEM768` + ECDSA public-key pinning.
  - `MASQUE (HTTP/2 TLS 1.3)` — TCP transport for carriers that block or throttle UDP/QUIC.
  - `MASQUE-in-MASQUE` — double HTTP/2 TLS 1.3 mTLS tunnels with independent enrolled device keys.
  - **Live MASQUE endpoint scanner** — RFC 9000 QUIC Version Negotiation probe (`UDP/443`) for HTTP/3 and TLS 1.3 + ALPN `h2` probe (`TCP/443`) for HTTP/2, `MASQUE-in-MASQUE`, and `Tor → MASQUE H2`.
- **Tor (`Tor Expert Bundle 16.0.4`, `BSD-3-Clause`) — separate from Psiphon** (`libtor.so` fetched in CI across all 3 ABIs):
  - `Tor only` — optimized `torrc` with `ConnectionPadding 1`, `HardwareAccel 1`, `AvoidDiskWrites 1`, `UseMicrodescriptors 1`, and `0700` private dirs.
  - `WARP → Tor` — Tor tunneled inside obfuscated WARP WireGuard/STUN (hides Tor traffic from carrier DPI).
  - `Tor → MASQUE (H2)` — MASQUE HTTP/2 over Tor TCP for a real Cloudflare WARP exit IP + UDP inside the tunnel (supports custom or scanned MASQUE endpoint).
- **Minimal Threat identity**: matte-black & dark-brown shield-`"T"` launcher icon across all mipmap densities, matching monochrome notification & Quick Settings icon (`ic_throne_tile.xml`), and cleaned About screen.
- **Zero-Sni (formerly AlfredSni) Go `dialMode` engine** integrated directly inside Xray (replacing legacy Decoy222), with global & structured per-profile VLESS controls.
- **Serverless direct bypass presets** combining Xray `dialMode`, fallback, fragmentation, and `oob+split`.
- **Keepalive & Doze stability fixes**: removed `box.pause()` in Doze, `wakeResetConnections` default `false`, `START_STICKY` with `rememberEnable` guard, `GOMEMLIMIT=128MiB`, and `VpnService` loopback guard (`addDisallowedApplication`).
- **Slimmed core**: stripped unused heavy protocols (`OpenConnect`, `IKEv2`, `NaiveProxy/cronet`).
- **Default `AllVLESS`** Xray preference and persistent release signing so updates install cleanly in-place.

## Installation

Download signed APKs (`Threat-0.1.0-arm64-v8a.apk`, `Threat-0.1.0-armeabi-v7a.apk`, `Threat-0.1.0-x86_64.apk`) from [GitHub Releases (`v0.1.0`)](https://github.com/AlfredRttz/Threat/releases/tag/v0.1.0).  
Because `Threat` uses package ID `io.reing.app`, it installs cleanly alongside other clients without signature conflicts (and upgrades in-place over previous ReiNg/Threat builds).

Minimum Android version: **Android 7.0 (API 24)** (**Android 8.0 / API 26** for `libtor.so` Tor modes).

## Credits & License

Licensed under **GNU General Public License v3.0** ([LICENSE](LICENSE)).

Threat is based on [throneproj/ThroneForAndroid](https://github.com/throneproj/ThroneForAndroid) (`GPL-3.0`) and includes work from:

- [AlfredRttz/AlfredCore](https://github.com/AlfredRttz/AlfredCore) & [AlfredRttz/Zero-Sni](https://github.com/AlfredRttz/Zero-Sni)
- [Diniboy1123/usque](https://github.com/Diniboy1123/usque) (`MIT`) — Cloudflare consumer MASQUE
- [The Tor Project](https://www.torproject.org/) (`BSD-3-Clause`) — Tor Expert Bundle `16.0.4`
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box) & [XTLS/Xray-core](https://github.com/xtls/xray-core)
- [MatsuriDayo/NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid)
- [SagerNet/SagerNet](https://github.com/SagerNet/SagerNet)
- [shadowsocks/shadowsocks-android](https://github.com/shadowsocks/shadowsocks-android)
