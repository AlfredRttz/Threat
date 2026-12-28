<div align="center">

<img src=".github/images/logo.png" width="128" alt="ReiNg logo">

# ReiNg

**High-stability multi-protocol Android VPN client — based on [ThroneForAndroid](https://github.com/throneproj/ThroneForAndroid) (`GPL-3.0`)**

[![Release](https://img.shields.io/github/v/release/AlfredRttz/ReiNg?style=flat-square&label=release&color=6E4020)](https://github.com/AlfredRttz/ReiNg/releases/latest)
[![License](https://img.shields.io/github/license/AlfredRttz/ReiNg?style=flat-square&color=6E7781)](LICENSE)

</div>

**ReiNg** (`io.reing.app`) is an independent, actively customized Android proxy & VPN client built on top of `ThroneForAndroid` (`GPL-3.0`), tuned for restrictive networks and long-lived stability.

## Key Enhancements in ReiNg

- **Alfred Core (`v0.9.12`) integrated natively** (`libalfredcore.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`, plus `libpsiphon-tunnel-core.so` on `arm64-v8a`):
  - Smart fast-protocol priority (`TLS-OSSH`, `OSSH`, `SSH`) with automatic fallback to all protocols (including `MEEK`) in `chain` mode.
  - `WARP-in-WARP` (`wow`), `STUN / WebRTC Decoy` (`stun`), `AlfredProto v2`, always-on UDP-over-WARP, watchdog auto-restart, and optional `Alfred` UDP pairing for `VLESS`/`Workers`/`Trojan` TCP.
- **AlfredSni Go `dialMode` engine** integrated directly inside Xray (replacing legacy Decoy222), with global & structured per-profile VLESS controls.
- **Serverless direct bypass presets** combining Xray `dialMode`, fallback, fragmentation, and `oob+split`.
- **Keepalive & Doze stability fixes**: removed `box.pause()` in Doze, `wakeResetConnections` default `false`, `START_STICKY` with `rememberEnable` guard, `GOMEMLIMIT=128MiB`, and `VpnService` loopback guard (`addDisallowedApplication`).
- **Slimmed core**: stripped unused heavy protocols (`OpenConnect`, `IKEv2`, `NaiveProxy/cronet`).
- **Default `AllVLESS`** Xray preference and persistent release signing so updates install cleanly in-place.

## Installation

Download signed APKs (`arm64-v8a`, `armeabi-v7a`, `x86_64`) from [GitHub Releases](https://github.com/AlfredRttz/ReiNg/releases).  
Because `ReiNg` uses package ID `io.reing.app`, it installs cleanly alongside other clients without signature conflicts.

Minimum Android version: **Android 7.0 (API 24)**.

## Credits & License

Licensed under **GNU General Public License v3.0** ([LICENSE](LICENSE)).

ReiNg is based on [throneproj/ThroneForAndroid](https://github.com/throneproj/ThroneForAndroid) (`GPL-3.0`) and includes work from:

- [AlfredRttz/AlfredCore](https://github.com/AlfredRttz/AlfredCore) & [AlfredRttz/AlfredSni](https://github.com/AlfredRttz/AlfredSni)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box) & [XTLS/Xray-core](https://github.com/xtls/xray-core)
- [MatsuriDayo/NekoBoxForAndroid](https://github.com/MatsuriDayo/NekoBoxForAndroid)
- [SagerNet/SagerNet](https://github.com/SagerNet/SagerNet)
- [shadowsocks/shadowsocks-android](https://github.com/shadowsocks/shadowsocks-android)
