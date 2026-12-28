#!/usr/bin/env python3
"""Patch Diniboy1123/usque v5.0.0 to support UPSTREAM_SOCKS for chained modes.

Uses a zero-dependency RFC 1928 SOCKS5 dialer (no go.mod/go.sum changes).
Enables:
  - MASQUE-in-MASQUE (inner HTTP/2 TLS 1.3 mTLS dialed over outer SOCKS5)
  - Tor -> MASQUE (HTTP/2 TLS 1.3 mTLS dialed over Tor SOCKS5)
  - Automatic Cloudflare registration/enrollment over UPSTREAM_SOCKS
"""
from pathlib import Path
import sys


UPSTREAM_GO = r'''package api

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func upstreamSOCKS() string {
	return strings.TrimSpace(os.Getenv("UPSTREAM_SOCKS"))
}

func dialViaUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	upstream := upstreamSOCKS()
	if upstream == "" {
		return (&net.Dialer{Timeout: 20 * time.Second}).DialContext(ctx, network, addr)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("UPSTREAM_SOCKS only supports TCP, got %s", network)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	d := &net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to UPSTREAM_SOCKS %s: %w", upstream, err)
	}

	deadline := time.Now().Add(20 * time.Second)
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	_ = conn.SetDeadline(deadline)

	// RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting write failed: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting read failed: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 greeting rejected: %x %x", resp[0], resp[1])
	}

	// RFC 1928 CONNECT request
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("SOCKS5 hostname too long: %d", len(host))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT write failed: %w", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT reply failed: %w", err)
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT rejected (rep=0x%02x) for %s", hdr[1], addr)
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("SOCKS5 CONNECT domain length failed: %w", err)
		}
		skip = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT unknown ATYP: 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT drain failed: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func init() {
	if upstream := upstreamSOCKS(); upstream != "" {
		log.Printf("MASQUE upstream SOCKS5 enabled: %s", upstream)
		apiClient.Transport = &http.Transport{
			DialContext:         dialViaUpstream,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 20 * time.Second,
		}
	}
}
'''


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence for {label}, found {count}")
    return text.replace(old, new, 1)


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <usque-dir>")
    root = Path(sys.argv[1])
    masque_path = root / "api" / "masque.go"
    if not masque_path.is_file():
        raise FileNotFoundError(f"Missing {masque_path}")

    upstream_path = root / "api" / "upstream.go"
    upstream_path.write_text(UPSTREAM_GO, encoding="utf-8")

    src = masque_path.read_text(encoding="utf-8")
    src = replace_once(
        src,
        "func (t *connTracker) dial(ctx context.Context, network, addr string) (net.Conn, error) {\n"
        "\tconn, err := (&net.Dialer{}).DialContext(ctx, network, addr)",
        "func (t *connTracker) dial(ctx context.Context, network, addr string) (net.Conn, error) {\n"
        "\tconn, err := dialViaUpstream(ctx, network, addr)",
        "connTracker.dial",
    )
    src = replace_once(
        src,
        "\tproxyURL, _ := http.ProxyFromEnvironment(&http.Request{URL: parsedURI})",
        "\tvar proxyURL *url.URL\n"
        "\tvar proxyFunc func(*http.Request) (*url.URL, error)\n"
        "\tif upstreamSOCKS() == \"\" {\n"
        "\t\tproxyURL, _ = http.ProxyFromEnvironment(&http.Request{URL: parsedURI})\n"
        "\t\tproxyFunc = http.ProxyFromEnvironment\n"
        "\t}",
        "proxyURL init",
    )
    src = replace_once(
        src,
        "\t\tProxy:              http.ProxyFromEnvironment,",
        "\t\tProxy:              proxyFunc,",
        "transport.Proxy",
    )
    masque_path.write_text(src, encoding="utf-8")
    print(f"Patched {masque_path} and wrote {upstream_path}")


if __name__ == "__main__":
    main()
