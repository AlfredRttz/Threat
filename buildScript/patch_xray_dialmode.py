#!/usr/bin/env python3
"""Patch throneproj/xray-core inside ThroneCore build with our original AlfredSni
Go engine + dialMode (alfredsni / split / oob / ttl / Decoy222-compat).

Zero external cloning of parsa222/Xray-core — all decoy, page-swap, TCP_INFO pacing,
prefix-cache, SNI-split fallback, and protobuf-carrier code is generated inline.
"""
import os
import re
import shutil
import subprocess
import sys

PREFIX_CACHE_GO = r'''package alfredsni

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	prefixCacheCap = 64
	splitBackoff   = 5 * time.Minute
)

type prefixEntry struct {
	prefix      netip.Prefix
	ttl         int
	fails       int
	preferSplit bool
	updatedAt   time.Time
}

type PrefixCache struct {
	mu      sync.Mutex
	entries []prefixEntry
}

var defaultCache = &PrefixCache{
	entries: make([]prefixEntry, 0, prefixCacheCap),
}

func extractPrefix(addr net.Addr) (netip.Prefix, bool) {
	if addr == nil {
		return netip.Prefix{}, false
	}
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil {
			return netip.Prefix{}, false
		}
		var ok bool
		ip, ok = netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Prefix{}, false
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return netip.Prefix{}, false
		}
		parsed, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Prefix{}, false
		}
		ip = parsed
	}
	ip = ip.Unmap()
	if ip.Is4() {
		p, err := ip.Prefix(24)
		return p, err == nil
	}
	if ip.Is6() {
		p, err := ip.Prefix(48)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

func (c *PrefixCache) findOrAllocLocked(pfx netip.Prefix, defaultTTL int, now time.Time) *prefixEntry {
	oldest := 0
	for i := range c.entries {
		if c.entries[i].prefix == pfx {
			return &c.entries[i]
		}
		if c.entries[i].updatedAt.Before(c.entries[oldest].updatedAt) {
			oldest = i
		}
	}
	if len(c.entries) < prefixCacheCap {
		c.entries = append(c.entries, prefixEntry{
			prefix:    pfx,
			ttl:       defaultTTL,
			updatedAt: now,
		})
		return &c.entries[len(c.entries)-1]
	}
	c.entries[oldest] = prefixEntry{
		prefix:    pfx,
		ttl:       defaultTTL,
		updatedAt: now,
	}
	return &c.entries[oldest]
}

// TTL returns the learned low TTL for addr's prefix (/24 IPv4, /48 IPv6), or defaultTTL.
func (c *PrefixCache) TTL(addr net.Addr, defaultTTL int) int {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return defaultTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.entries {
		if c.entries[i].prefix == pfx {
			if c.entries[i].ttl >= 2 && c.entries[i].ttl <= 32 {
				return c.entries[i].ttl
			}
			break
		}
	}
	return defaultTTL
}

// PrefersSplit reports whether addr's prefix is currently in SNI-split backoff.
func (c *PrefixCache) PrefersSplit(addr net.Addr) bool {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.entries {
		if c.entries[i].prefix == pfx {
			if c.entries[i].preferSplit {
				if now.Sub(c.entries[i].updatedAt) < splitBackoff {
					return true
				}
				// Re-probe decoy swap after the backoff window expires.
				c.entries[i].preferSplit = false
				c.entries[i].fails = 0
			}
			break
		}
	}
	return false
}

// RecordSuccess records a healthy handshake attempt for addr's prefix.
func (c *PrefixCache) RecordSuccess(addr net.Addr, usedMirage bool, ttlUsed int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, clampTTL(ttlUsed), now)
	if usedMirage {
		e.ttl = clampTTL(ttlUsed)
		e.fails = 0
		e.preferSplit = false
	}
	e.updatedAt = now
}

// RecordFail lowers the learned TTL on early ACK and enters split backoff after 2 fails.
func (c *PrefixCache) RecordFail(addr net.Addr, ttlTooHigh bool, ttlUsed int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, clampTTL(ttlUsed), now)
	if ttlTooHigh && ttlUsed > 2 {
		e.ttl = ttlUsed - 1
	}
	e.fails++
	if e.fails >= 2 {
		e.preferSplit = true
	}
	e.updatedAt = now
}

func clampTTL(v int) int {
	if v < 1 {
		return 6
	}
	if v > 32 {
		return 32
	}
	return v
}
'''

TLS_CRAFT_GO = r'''package alfredsni

import (
	"crypto/rand"
	"encoding/binary"
)

var defaultSNIs = []string{
	"www.cloudflare.com",
	"cdnjs.cloudflare.com",
	"cdn.jsdelivr.net",
	"fonts.gstatic.com",
	"ajax.googleapis.com",
	"dl.google.com",
	"www.microsoft.com",
	"www.apple.com",
}

var greaseValues = []uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

var defaultSigAlgs = []byte{
	0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
	0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
	0x08, 0x06,
}

var defaultALPN = []byte{
	0x00, 0x0c,
	0x02, 'h', '2',
	0x08, 'h', 't', 't', 'p', '/', '1', '.', '1',
}

// ClientHelloInfo holds parsed SNI coordinates from a TLS ClientHello record.
type ClientHelloInfo struct {
	IsClientHello bool
	SNIOffset     int
	SNILen        int
	SNIHost       string
}

func pickByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

func pickGrease() uint16 {
	return greaseValues[int(pickByte())%len(greaseValues)]
}

// PickDefaultSNI selects a benign CDN SNI from the built-in pool.
func PickDefaultSNI() string {
	return defaultSNIs[int(pickByte())%len(defaultSNIs)]
}

// ParseClientHello parses a TLS ClientHello record and locates its server_name (SNI) value.
func ParseClientHello(buf []byte) ClientHelloInfo {
	var info ClientHelloInfo
	if len(buf) < 44 {
		return info
	}
	if buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
		return info
	}
	info.IsClientHello = true

	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(buf) {
		recEnd = len(buf)
	}
	hsLen := int(buf[6])<<16 | int(buf[7])<<8 | int(buf[8])
	hsEnd := 9 + hsLen
	if hsEnd > recEnd {
		hsEnd = recEnd
	}

	off := 9 + 2 + 32 // legacy_version + random
	if off+1 > hsEnd {
		return info
	}
	sidLen := int(buf[off])
	off++
	if off+sidLen+2 > hsEnd {
		return info
	}
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if off+csLen+1 > hsEnd {
		return info
	}
	off += csLen

	compLen := int(buf[off])
	off++
	if off+compLen+2 > hsEnd {
		return info
	}
	off += compLen

	extTotal := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > hsEnd {
		extEnd = hsEnd
	}

	for off+4 <= extEnd {
		etype := binary.BigEndian.Uint16(buf[off : off+2])
		elen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		off += 4
		if off+elen > extEnd {
			break
		}
		if etype == 0x0000 && elen >= 5 {
			listLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
			p := off + 2
			listEnd := p + listLen
			if listEnd > off+elen {
				listEnd = off + elen
			}
			for p+3 <= listEnd {
				nameType := buf[p]
				nameLen := int(binary.BigEndian.Uint16(buf[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					info.SNIOffset = p
					info.SNILen = nameLen
					end := p + nameLen
					if nameLen > 255 {
						end = p + 255
					}
					info.SNIHost = string(buf[p:end])
					return info
				}
				p += nameLen
			}
		}
		off += elen
	}
	return info
}

func appendU16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func buildDecoyInner(sni string, targetLen int, fullBrowser bool) []byte {
	if len(sni) == 0 || len(sni) > 240 || targetLen <= 0 || targetLen > 16384 {
		return nil
	}
	greaseCS := pickGrease()
	greaseExt := pickGrease()
	greaseGrp := pickGrease()

	exts := make([]byte, 0, 256)
	if fullBrowser {
		exts = appendU16(exts, greaseExt)
		exts = appendU16(exts, 0)
	}

	// server_name (SNI)
	sniListLen := 1 + 2 + len(sni)
	sniExtLen := 2 + sniListLen
	exts = appendU16(exts, 0x0000)
	exts = appendU16(exts, uint16(sniExtLen))
	exts = appendU16(exts, uint16(sniListLen))
	exts = append(exts, 0x00)
	exts = appendU16(exts, uint16(len(sni)))
	exts = append(exts, sni...)

	if fullBrowser {
		// supported_versions (GREASE + TLS 1.3 + TLS 1.2)
		exts = appendU16(exts, 0x002b)
		exts = appendU16(exts, 7)
		exts = append(exts, 6)
		exts = appendU16(exts, greaseGrp)
		exts = append(exts, 0x03, 0x04, 0x03, 0x03)

		// supported_groups (GREASE + x25519 + secp256r1 + secp384r1)
		exts = appendU16(exts, 0x000a)
		exts = appendU16(exts, 10)
		exts = appendU16(exts, 8)
		exts = appendU16(exts, greaseGrp)
		exts = appendU16(exts, 0x001d)
		exts = appendU16(exts, 0x0017)
		exts = appendU16(exts, 0x0018)

		// ec_point_formats (uncompressed)
		exts = appendU16(exts, 0x000b)
		exts = appendU16(exts, 2)
		exts = append(exts, 1, 0)

		// signature_algorithms
		exts = appendU16(exts, 0x000d)
		exts = appendU16(exts, uint16(2+len(defaultSigAlgs)))
		exts = appendU16(exts, uint16(len(defaultSigAlgs)))
		exts = append(exts, defaultSigAlgs...)

		// psk_key_exchange_modes (psk_dhe_ke)
		exts = appendU16(exts, 0x002d)
		exts = appendU16(exts, 2)
		exts = append(exts, 1, 1)

		// ALPN (h2, http/1.1)
		exts = appendU16(exts, 0x0010)
		exts = appendU16(exts, uint16(len(defaultALPN)))
		exts = append(exts, defaultALPN...)
	}

	sidLen := 0
	var ciphers []uint16
	if fullBrowser {
		sidLen = 32
		ciphers = []uint16{greaseCS, 0x1301, 0x1302, 0x1303, 0xc02f}
	} else {
		ciphers = []uint16{0x1301}
	}
	csLen := len(ciphers) * 2
	minBody := 2 + 32 + 1 + sidLen + 2 + csLen + 2 + 2 + len(exts)
	minTotal := 5 + 4 + minBody
	if targetLen < minTotal {
		return nil
	}

	addPad := false
	padLen := 0
	if targetLen >= minTotal+4 {
		addPad = true
		padLen = targetLen - (minTotal + 4)
	} else if targetLen != minTotal {
		return nil
	}

	finalExtLen := len(exts)
	if addPad {
		finalExtLen += 4 + padLen
	}
	hsLen := 2 + 32 + 1 + sidLen + 2 + csLen + 2 + 2 + finalExtLen
	recLen := 4 + hsLen

	out := make([]byte, 0, targetLen)
	out = append(out, 0x16, 0x03, 0x01)
	out = appendU16(out, uint16(recLen))
	out = append(out, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	out = append(out, 0x03, 0x03)

	rnd := make([]byte, 32+sidLen)
	_, _ = rand.Read(rnd)
	out = append(out, rnd[:32]...)
	out = append(out, byte(sidLen))
	if sidLen > 0 {
		out = append(out, rnd[32:]...)
	}
	out = appendU16(out, uint16(csLen))
	for _, cs := range ciphers {
		out = appendU16(out, cs)
	}
	out = append(out, 0x01, 0x00)
	out = appendU16(out, uint16(finalExtLen))
	out = append(out, exts...)
	if addPad {
		out = appendU16(out, 0x0015) // RFC 7685 padding
		out = appendU16(out, uint16(padLen))
		out = append(out, make([]byte, padLen)...)
	}
	if len(out) != targetLen {
		return nil
	}
	return out
}

// BuildDecoyHello builds a Chrome/GREASE TLS 1.3 ClientHello decoy of exact length targetLen.
// Falls back to a compact ClientHello when targetLen is too small for the full browser shape.
func BuildDecoyHello(fakeSNI string, targetLen int) []byte {
	if out := buildDecoyInner(fakeSNI, targetLen, true); len(out) == targetLen {
		return out
	}
	return buildDecoyInner(fakeSNI, targetLen, false)
}
'''

CONN_GO = r'''package alfredsni

import (
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	ModeAuto   = "auto"
	ModeMirage = "mirage"
	ModeSplit  = "split"
	ModeDirect = "direct"

	DefaultTTL        = 6
	DefaultSplitDelay = 4 * time.Millisecond
)

// Config configures AlfredSni evasion for a single TCP connection.
type Config struct {
	Mode       string
	FakeSNI    string
	TTL        int
	AutoTTL    bool
	SplitDelay time.Duration
	SplitChunk int
}

type swapResult struct {
	ttlUsed    int
	ttlTooHigh bool
	tainted    bool
	err        error
}

// Conn wraps a TCP net.Conn and applies AlfredSni decoy page-swap / SNI-split on the first TLS ClientHello.
type Conn struct {
	net.Conn
	cfg        Config
	redial     func() (net.Conn, error)
	mu         sync.Mutex
	firstDone  bool
	decoyBuild func(name string, below int) []byte
	cache      *PrefixCache
}

// NewConn creates an AlfredSni wrapper around c. redial is optional and enables transparent
// 1-shot retry with SNI-split on a fresh socket when an early ACK proves the low TTL was too high.
func NewConn(c net.Conn, cfg Config, redial func() (net.Conn, error)) *Conn {
	if cfg.Mode == "" {
		cfg.Mode = ModeAuto
	}
	if cfg.TTL < 1 || cfg.TTL > 32 {
		cfg.TTL = DefaultTTL
	}
	if cfg.SplitDelay < 0 {
		cfg.SplitDelay = DefaultSplitDelay
	}
	return &Conn{
		Conn:   c,
		cfg:    cfg,
		redial: redial,
		cache:  defaultCache,
	}
}

// RawConn exposes the underlying net.Conn for unwrappers (e.g. uTLS fingerprint hooks).
func (c *Conn) RawConn() net.Conn {
	return c.Conn
}

// SetDecoyHello lets uTLS supply a fingerprint-matched decoy ClientHello when one fits.
func (c *Conn) SetDecoyHello(fn func(name string, below int) []byte) {
	c.mu.Lock()
	c.decoyBuild = fn
	c.mu.Unlock()
}

func (c *Conn) buildDecoy(fakeSNI string, targetLen int) []byte {
	c.mu.Lock()
	fn := c.decoyBuild
	c.mu.Unlock()
	if fn != nil {
		// If uTLS yields a smaller ClientHello, pad it up? No, page-swap requires exact targetLen,
		// so only use uTLS raw hello when its exact length matches, else build our exact-length GREASE decoy.
		if raw := fn(fakeSNI, targetLen+1); len(raw) == targetLen {
			return raw
		}
	}
	return BuildDecoyHello(fakeSNI, targetLen)
}

func writeAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return net.ErrClosed
		}
	}
	return nil
}

func (c *Conn) writeSNISplit(dst net.Conn, b []byte, info ClientHelloInfo) error {
	if tc := unwrapTCPConn(dst); tc != nil {
		_ = tc.SetNoDelay(true)
	}
	splitAt := 0
	if info.SNILen >= 2 && info.SNIOffset+info.SNILen <= len(b) {
		splitAt = info.SNIOffset + info.SNILen/2
	} else if c.cfg.SplitChunk > 0 && c.cfg.SplitChunk < len(b) {
		splitAt = c.cfg.SplitChunk
	} else if len(b) > 5 {
		splitAt = 5
	} else {
		return writeAll(dst, b)
	}
	if err := writeAll(dst, b[:splitAt]); err != nil {
		return err
	}
	if c.cfg.SplitDelay > 0 {
		time.Sleep(c.cfg.SplitDelay)
	}
	return writeAll(dst, b[splitAt:])
}

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.firstDone {
		dst := c.Conn
		c.mu.Unlock()
		return dst.Write(b)
	}
	c.firstDone = true
	dst := c.Conn
	c.mu.Unlock()

	if c.cfg.Mode == ModeDirect || len(b) == 0 || len(b) > 16384 {
		return dst.Write(b)
	}
	info := ParseClientHello(b)
	if !info.IsClientHello {
		return dst.Write(b)
	}

	if c.cfg.Mode == ModeSplit {
		if err := c.writeSNISplit(dst, b, info); err != nil {
			return 0, err
		}
		c.cache.RecordSuccess(dst.RemoteAddr(), false, c.cfg.TTL)
		return len(b), nil
	}

	if c.cfg.Mode == ModeAuto && c.cache.PrefersSplit(dst.RemoteAddr()) {
		if err := c.writeSNISplit(dst, b, info); err != nil {
			return 0, err
		}
		c.cache.RecordSuccess(dst.RemoteAddr(), false, c.cfg.TTL)
		return len(b), nil
	}

	fakeSNI := c.cfg.FakeSNI
	if fakeSNI == "" {
		fakeSNI = PickDefaultSNI()
	}
	decoy := c.buildDecoy(fakeSNI, len(b))
	if len(decoy) != len(b) {
		if err := c.writeSNISplit(dst, b, info); err != nil {
			return 0, err
		}
		c.cache.RecordSuccess(dst.RemoteAddr(), false, c.cfg.TTL)
		return len(b), nil
	}

	lowTTL := c.cfg.TTL
	if c.cfg.AutoTTL {
		lowTTL = clampTTL(c.cache.TTL(dst.RemoteAddr(), c.cfg.TTL))
	}
	res := sendDecoySwap(dst, decoy, b, lowTTL)
	if res.err == nil && !res.ttlTooHigh {
		c.cache.RecordSuccess(dst.RemoteAddr(), true, res.ttlUsed)
		return len(b), nil
	}

	if res.tainted || res.ttlTooHigh {
		c.cache.RecordFail(dst.RemoteAddr(), res.ttlTooHigh, res.ttlUsed)
		if c.redial != nil {
			fresh, err := c.redial()
			if err == nil {
				_ = dst.Close()
				c.mu.Lock()
				c.Conn = fresh
				c.mu.Unlock()
				if err := c.writeSNISplit(fresh, b, info); err != nil {
					return 0, err
				}
				c.cache.RecordSuccess(fresh.RemoteAddr(), false, res.ttlUsed)
				return len(b), nil
			}
		}
		if res.err != nil {
			return 0, res.err
		}
		// Without a redial hook, the decoy bytes are already on the wire; return len(b) only if caller retries.
		return len(b), nil
	}

	// Untainted syscall failure (e.g. non-Linux stub or Sendfile unsupported before bytes left): split cleanly.
	c.cache.RecordFail(dst.RemoteAddr(), false, res.ttlUsed)
	if err := c.writeSNISplit(dst, b, info); err != nil {
		return 0, err
	}
	c.cache.RecordSuccess(dst.RemoteAddr(), false, res.ttlUsed)
	return len(b), nil
}

func unwrapTCPConn(c net.Conn) *net.TCPConn {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc
		}
		if rc, ok := c.(interface{ RawConn() net.Conn }); ok {
			next := rc.RawConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return nil
}

func unwrapSyscallConn(c net.Conn) syscall.Conn {
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			return sc
		}
		if rc, ok := c.(interface{ RawConn() net.Conn }); ok {
			next := rc.RawConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return nil
}
'''

CONN_LINUX_GO = r'''//go:build linux

package alfredsni

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var pageFence uint32

func isNativeIPv6(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil {
			return false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		return ok && ip.Unmap().Is6()
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return false
		}
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Unmap().Is6()
	}
}

func getEffectiveTTL(fd int, isV6 bool) int {
	if isV6 {
		if v, err := unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS); err == nil && v > 0 {
			return v
		}
		return 64
	}
	if v, err := unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL); err == nil && v > 0 {
		return v
	}
	return 64
}

func setEffectiveTTL(fd int, isV6 bool, ttl int) error {
	if isV6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

func openTempPageFile() (fd int, cleanup func(), err error) {
	dir := os.TempDir()
	if ffd, e := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600); e == nil && ffd >= 0 {
		return ffd, func() { _ = unix.Close(ffd) }, nil
	}
	f, e := os.CreateTemp(dir, ".asni-*")
	if e != nil {
		return -1, nil, e
	}
	_ = os.Remove(f.Name())
	return int(f.Fd()), func() { _ = f.Close() }, nil
}

func writeFullFD(fd int, b []byte) error {
	for len(b) > 0 {
		n, err := unix.Write(fd, b)
		if n > 0 {
			b = b[n:]
		}
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func sendDecoySwap(dst net.Conn, decoy, real []byte, lowTTL int) swapResult {
	res := swapResult{ttlUsed: clampTTL(lowTTL)}
	sc := unwrapSyscallConn(dst)
	if sc == nil {
		res.err = errors.New("alfredsni: underlying conn does not expose syscall.Conn")
		return res
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		res.err = err
		return res
	}

	ffd, closeFile, err := openTempPageFile()
	if err != nil {
		res.err = err
		return res
	}
	defer closeFile()

	if err := writeFullFD(ffd, decoy); err != nil {
		res.err = err
		return res
	}
	mapped, err := unix.Mmap(ffd, 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		res.err = err
		return res
	}
	defer func() { _ = unix.Munmap(mapped) }()

	isV6 := isNativeIPv6(dst.RemoteAddr())
	var innerErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		sockFD := int(fd)
		_ = unix.SetsockoptInt(sockFD, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
		origTTL := getEffectiveTTL(sockFD, isV6)

		targetWait := 6 * time.Millisecond
		if ti, e := unix.GetsockoptTCPInfo(sockFD, unix.IPPROTO_TCP, unix.TCP_INFO); e == nil && ti.Rtt > 0 {
			paced := time.Duration(ti.Rtt/6) * time.Microsecond
			if paced < 2*time.Millisecond {
				paced = 2 * time.Millisecond
			}
			if paced > 12*time.Millisecond {
				paced = 12 * time.Millisecond
			}
			targetWait = paced
		}

		if e := setEffectiveTTL(sockFD, isV6, res.ttlUsed); e != nil {
			innerErr = e
			return
		}
		defer func() {
			_ = setEffectiveTTL(sockFD, isV6, origTTL)
		}()

		var off int64
		sent := 0
		deadline := time.Now().Add(50 * time.Millisecond)
		for sent < len(decoy) {
			n, e := unix.Sendfile(sockFD, ffd, &off, len(decoy)-sent)
			if n > 0 {
				sent += n
			}
			if e == unix.EINTR {
				continue
			}
			if e == unix.EAGAIN || e == unix.EWOULDBLOCK {
				if time.Now().After(deadline) {
					innerErr = e
					res.tainted = sent > 0
					return
				}
				time.Sleep(500 * time.Microsecond)
				continue
			}
			if e != nil {
				innerErr = e
				res.tainted = sent > 0
				return
			}
			if n == 0 {
				innerErr = errors.New("alfredsni: sendfile returned 0")
				res.tainted = sent > 0
				return
			}
		}

		// Poll TCP_INFO briefly while the low-TTL decoy travels toward the DPI box.
		// If unacked drops to 0 after >=1ms, the real server already ACKed the decoy (TTL too high).
		waited := time.Duration(0)
		for waited < targetWait {
			time.Sleep(500 * time.Microsecond)
			waited += 500 * time.Microsecond
			if ti, e := unix.GetsockoptTCPInfo(sockFD, unix.IPPROTO_TCP, unix.TCP_INFO); e == nil {
				if ti.Unacked == 0 && waited >= time.Millisecond {
					res.ttlTooHigh = true
					break
				}
			}
		}

		// Swap page-cache contents to the real ClientHello so kernel retransmission sends the real handshake.
		copy(mapped, real)
		atomic.AddUint32(&pageFence, 1)
	})
	if ctrlErr != nil {
		res.err = ctrlErr
		return res
	}
	res.err = innerErr
	return res
}
'''

CONN_OTHER_GO = r'''//go:build !linux

package alfredsni

import (
	"errors"
	"net"
)

func sendDecoySwap(_ net.Conn, _, _ []byte, lowTTL int) swapResult {
	return swapResult{
		ttlUsed: clampTTL(lowTTL),
		err:     errors.New("alfredsni: sendfile page-swap requires linux/android"),
	}
}
'''

DIALMODE_GO = r'''package internet

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/alfredsni"
)

type dialModeOptions struct {
	alfred       *alfredsni.Config
	oobV4        []byte
	oobV6        []byte
	ttlOnly      int
	frag         *fragSpec
	fallbackWait time.Duration
	fallback     *dialModeOptions
}

const defaultFallbackWait = 2000 * time.Millisecond

func parseDialMode(raw string) (*dialModeOptions, error) {
	return parseDialModeInner(raw, false)
}

func parseDialModeInner(raw string, nested bool) (*dialModeOptions, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	lower := strings.ToLower(s)
	if lower == "off" || lower == "direct" || lower == "none" {
		return &dialModeOptions{
			alfred: &alfredsni.Config{Mode: alfredsni.ModeDirect},
		}, nil
	}

	// fallback:<mode> or fallback.<waitMs>:<mode>
	if lower == "fallback" || strings.HasPrefix(lower, "fallback:") || strings.HasPrefix(lower, "fallback.") {
		if nested {
			return nil, fmt.Errorf("nested fallback dialMode is not allowed: %q", raw)
		}
		colon := strings.IndexByte(s, ':')
		if colon < 0 || colon+1 >= len(s) {
			return nil, fmt.Errorf("invalid dialMode fallback format: %q", raw)
		}
		head := strings.TrimSpace(lower[:colon])
		wait := defaultFallbackWait
		if strings.HasPrefix(head, "fallback.") {
			msStr := head[len("fallback."):]
			ms, err := strconv.Atoi(msStr)
			if err != nil || ms < 100 || ms > 15000 {
				return nil, fmt.Errorf("invalid dialMode fallback timeout: %q", raw)
			}
			wait = time.Duration(ms) * time.Millisecond
		}
		inner, err := parseDialModeInner(s[colon+1:], true)
		if err != nil || inner == nil {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("invalid dialMode fallback target: %q", raw)
		}
		if inner.alfred != nil && inner.alfred.Mode == alfredsni.ModeDirect {
			return inner, nil
		}
		return &dialModeOptions{
			fallbackWait: wait,
			fallback:     inner,
		}, nil
	}

	// frag / frag.sni -> merged TLS record-layer fragment + TCP packet-1 chunk split
	if lower == "frag" {
		return &dialModeOptions{
			frag: &fragSpec{
				recordLens:  []int{6, 32, 1},
				tcpLens:     []int{48, 1},
				tcpDelay:    time.Millisecond,
				maxSplit:    11,
				splitNonTLS: true,
			},
		}, nil
	}
	if lower == "frag.sni" {
		return &dialModeOptions{
			frag: &fragSpec{
				recordLens:  []int{38, 1},
				tcpLens:     []int{48, 1},
				tcpDelay:    time.Millisecond,
				maxSplit:    11,
				splitNonTLS: true,
			},
		}, nil
	}

	// split / split.<delayMs> / split.<chunk>.<delayMs>
	if lower == "split" || strings.HasPrefix(lower, "split.") {
		cfg := &alfredsni.Config{
			Mode:       alfredsni.ModeSplit,
			SplitDelay: alfredsni.DefaultSplitDelay,
		}
		if strings.HasPrefix(lower, "split.") {
			parts := strings.Split(s[len("split."):], ".")
			switch len(parts) {
			case 1:
				if d, err := strconv.Atoi(parts[0]); err == nil && d >= 0 && d <= 200 {
					cfg.SplitDelay = time.Duration(d) * time.Millisecond
				} else {
					return nil, fmt.Errorf("invalid dialMode split delay: %q", raw)
				}
			case 2:
				chunk, err1 := strconv.Atoi(parts[0])
				d, err2 := strconv.Atoi(parts[1])
				if err1 != nil || err2 != nil || chunk < 0 || chunk > 1024 || d < 0 || d > 200 {
					return nil, fmt.Errorf("invalid dialMode split params: %q", raw)
				}
				cfg.SplitChunk = chunk
				cfg.SplitDelay = time.Duration(d) * time.Millisecond
			default:
				return nil, fmt.Errorf("invalid dialMode split format: %q", raw)
			}
		}
		return &dialModeOptions{alfred: cfg}, nil
	}

	// alfredsni.* / mirage.* / decoy222.* (backward compatible with existing share links)
	for _, prefix := range []string{"alfredsni", "mirage", "decoy222"} {
		if lower == prefix || strings.HasPrefix(lower, prefix+".") {
			rest := ""
			if len(s) > len(prefix) {
				rest = s[len(prefix)+1:]
			}
			return &dialModeOptions{alfred: parseAlfredDialSpec(rest)}, nil
		}
	}

	// oob.<byte> or oob.<v4>,<v6> (with optional +split.<chunk>.<delayMs>[.<maxSplit>])
	if strings.HasPrefix(lower, "oob.") {
		val := s[len("oob."):]
		var frag *fragSpec
		if plus := strings.IndexByte(val, '+'); plus >= 0 {
			extra := strings.ToLower(strings.TrimSpace(val[plus+1:]))
			val = val[:plus]
			parsedFrag, err := parseOOBExtraSplit(extra, raw)
			if err != nil {
				return nil, err
			}
			frag = parsedFrag
		}
		pair := strings.SplitN(val, ",", 2)
		v4, err := parseOOBByte(pair[0])
		if err != nil {
			return nil, fmt.Errorf("invalid dialMode oob value: %q", raw)
		}
		opts := &dialModeOptions{oobV4: []byte{v4}, frag: frag}
		if len(pair) == 2 {
			v6, err := parseOOBByte(pair[1])
			if err != nil {
				return nil, fmt.Errorf("invalid dialMode oob v6 value: %q", raw)
			}
			opts.oobV6 = []byte{v6}
		} else {
			opts.oobV6 = []byte{v4}
		}
		return opts, nil
	}

	// ttl.<N> -> route through AlfredSni fixed-TTL mode so real ClientHello is never blackholed
	// if destination is farther than N hops.
	if strings.HasPrefix(lower, "ttl.") {
		val := s[len("ttl."):]
		pair := strings.SplitN(val, ",", 2)
		n, err := strconv.Atoi(strings.TrimSpace(pair[0]))
		if err != nil || n < 1 || n > 32 {
			return nil, fmt.Errorf("invalid dialMode ttl value: %q", raw)
		}
		return &dialModeOptions{
			alfred: &alfredsni.Config{
				Mode:    alfredsni.ModeMirage,
				TTL:     n,
				AutoTTL: false,
			},
			ttlOnly: n,
		}, nil
	}

	return nil, fmt.Errorf("unsupported dialMode: %q", raw)
}

func parseOOBByte(s string) (byte, error) {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || v < 0 || v > 255 {
		return 0, fmt.Errorf("bad byte")
	}
	return byte(v), nil
}

func parseOOBExtraSplit(extra, raw string) (*fragSpec, error) {
	if !strings.HasPrefix(extra, "split.") {
		return nil, fmt.Errorf("unsupported dialMode oob modifier: %q", raw)
	}
	parts := strings.Split(extra[len("split."):], ".")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, fmt.Errorf("invalid dialMode oob split format: %q", raw)
	}
	chunk, err1 := strconv.Atoi(parts[0])
	delayMs, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || chunk < 1 || chunk > 1024 || delayMs < 0 || delayMs > 200 {
		return nil, fmt.Errorf("invalid dialMode oob split params: %q", raw)
	}
	maxSplit := 2
	if len(parts) == 3 {
		ms, err3 := strconv.Atoi(parts[2])
		if err3 != nil || ms < 1 || ms > 64 {
			return nil, fmt.Errorf("invalid dialMode oob split maxSplit: %q", raw)
		}
		maxSplit = ms
	}
	return &fragSpec{
		tcpLens:     []int{chunk},
		tcpDelay:    time.Duration(delayMs) * time.Millisecond,
		maxSplit:    maxSplit,
		splitNonTLS: true,
	}, nil
}

func parseAlfredDialSpec(rest string) *alfredsni.Config {
	cfg := &alfredsni.Config{
		Mode:       alfredsni.ModeAuto,
		TTL:        alfredsni.DefaultTTL,
		AutoTTL:    true,
		SplitDelay: alfredsni.DefaultSplitDelay,
	}
	if rest == "" {
		return cfg
	}
	parts := strings.Split(rest, ".")
	i := 0
	for i < len(parts) {
		tok := strings.ToLower(strings.TrimSpace(parts[i]))
		switch {
		case tok == "auto":
			cfg.AutoTTL = true
			cfg.Mode = alfredsni.ModeAuto
			i++
		case tok == "embed":
			// Safely keep AlfredSni auto mode instead of injecting unknown TLS extensions.
			cfg.Mode = alfredsni.ModeAuto
			i++
		case tok == "ttl" && i+1 < len(parts):
			if n, err := strconv.Atoi(parts[i+1]); err == nil && n >= 1 && n <= 32 {
				cfg.TTL = n
				if !strings.EqualFold(parts[0], "auto") {
					cfg.AutoTTL = false
				}
				cfg.Mode = alfredsni.ModeMirage
				i += 2
				continue
			}
			i++
		case i == 0:
			if n, err := strconv.Atoi(tok); err == nil && n >= 1 && n <= 32 {
				cfg.TTL = n
				cfg.AutoTTL = false
				cfg.Mode = alfredsni.ModeMirage
				i++
				continue
			}
			cfg.FakeSNI = strings.Join(parts[i:], ".")
			return cfg
		default:
			cfg.FakeSNI = strings.Join(parts[i:], ".")
			return cfg
		}
	}
	return cfg
}

func isPrivateOrLocalDest(dest net.Destination) bool {
	if !dest.Address.Family().IsIP() {
		return false
	}
	ip, ok := netip.AddrFromSlice(dest.Address.IP())
	if !ok {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()
}
'''

DIALMODE_CONN_GO = r'''package internet

import (
	"net"
	"net/netip"
	"sync"
)

type oobConn struct {
	net.Conn
	oob  []byte
	once sync.Once
}

func newOOBConn(c net.Conn, oob []byte) net.Conn {
	return &oobConn{Conn: c, oob: oob}
}

func (c *oobConn) RawConn() net.Conn {
	return c.Conn
}

func (c *oobConn) Write(b []byte) (int, error) {
	c.once.Do(func() {
		if len(c.oob) > 0 {
			_ = sendOOB(c.Conn, c.oob)
		}
	})
	return c.Conn.Write(b)
}

func addrIsIPv6(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().Is6()
}
'''

DIALMODE_OOB_UNIX_GO = r'''//go:build unix

package internet

import (
	"net"
	"syscall"
)

func sendOOB(c net.Conn, data []byte) error {
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			rc, err := sc.SyscallConn()
			if err != nil {
				return err
			}
			var sendErr error
			if err := rc.Control(func(fd uintptr) {
				for {
					sendErr = syscall.Sendto(int(fd), data[:1], syscall.MSG_OOB, nil)
					if sendErr != syscall.EINTR {
						break
					}
				}
			}); err != nil {
				return err
			}
			return sendErr
		}
		if rc, ok := c.(interface{ RawConn() net.Conn }); ok {
			next := rc.RawConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return nil
}
'''

DIALMODE_OOB_OTHER_GO = r'''//go:build !unix

package internet

import "net"

func sendOOB(_ net.Conn, _ []byte) error {
	return nil
}
'''

DIALMODE_PROTO_GO = r'''package internet

import (
	"google.golang.org/protobuf/encoding/protowire"
)

// Field 199 avoids colliding with any upstream SocketConfig protobuf field number.
// Storing dialMode in unknownFields lets it survive proto.Marshal / proto.Unmarshal / proto.Clone
// without modifying the generated raw descriptor bytes.
const dialModeProtoFieldNumber protowire.Number = 199

func (x *SocketConfig) SetDialMode(mode string) {
	if x == nil {
		return
	}
	x.DialMode = mode
	if mode == "" {
		return
	}
	var buf []byte
	for b := x.unknownFields; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		m := protowire.ConsumeFieldValue(num, typ, b[n:])
		if m < 0 {
			break
		}
		if num != dialModeProtoFieldNumber {
			buf = append(buf, b[:n+m]...)
		}
		b = b[n+m:]
	}
	buf = protowire.AppendTag(buf, dialModeProtoFieldNumber, protowire.BytesType)
	buf = protowire.AppendString(buf, mode)
	x.unknownFields = buf
}

func (x *SocketConfig) WithDialMode(mode string) *SocketConfig {
	x.SetDialMode(mode)
	return x
}

func (x *SocketConfig) readDialModeFromUnknown() string {
	if x == nil || len(x.unknownFields) == 0 {
		return ""
	}
	for b := x.unknownFields; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		if num == dialModeProtoFieldNumber && typ == protowire.BytesType {
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return ""
			}
			return s
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return ""
		}
		b = b[m:]
	}
	return ""
}
'''

TLS_EMBED_DECOY_GO = r'''
// decoyHello builds a ClientHello matching uTLS fingerprint id for name shorter than below.
func decoyHello(name string, id utls.ClientHelloID, below int) (fits []byte) {
	for i := 0; i < 24; i++ {
		u := utls.UClient(nil, &utls.Config{ServerName: name, InsecureSkipVerify: true}, id)
		if u.BuildHandshakeState() != nil {
			break
		}
		raw := u.HandshakeState.Hello.Raw
		if len(raw) > 16384 {
			id.Seed = nil
			continue
		}
		hello := append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		if len(hello) < below {
			fits = hello
			if bytes.Index(hello, []byte(name)) < 1000 {
				break
			}
		}
		id.Seed = nil
	}
	return fits
}

// EmbedDecoy supplies a fingerprint-matched decoy ClientHello builder to an AlfredSni conn under c.
func EmbedDecoy(c net.Conn, u *utls.UConn) {
	id := u.ClientHelloID
	if id == utls.HelloGolang {
		return
	}
	for c != nil {
		if d, ok := c.(interface {
			SetDecoyHello(func(name string, below int) []byte)
		}); ok {
			d.SetDecoyHello(func(name string, below int) []byte { return decoyHello(name, id, below) })
			return
		}
		if rc, ok := c.(interface{ RawConn() net.Conn }); ok {
			next := rc.RawConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		return
	}
}
'''

DIALMODE_FALLBACK_GO = r'''package internet

import (
	"context"
	go_errors "errors"
	"net"
	"sync"
	"time"
)

const (
	maxFallbackBuf = 16384
	mergeIdleWait  = 30 * time.Millisecond
)

type fragSpec struct {
	recordLens  []int
	tcpLens     []int
	tcpDelay    time.Duration
	maxSplit    int
	splitNonTLS bool
}

func isPartialTLSRecord(b []byte) bool {
	if len(b) == 0 || b[0] != 0x16 {
		return false
	}
	if len(b) < 5 {
		return true
	}
	if b[1] != 0x03 {
		return false
	}
	recLen := (int(b[3]) << 8) | int(b[4])
	if recLen <= 0 || recLen > 16384 {
		return false
	}
	return len(b) < 5+recLen
}

func isCompleteTLSClientHello(b []byte) (int, bool) {
	if len(b) <= 5 || b[0] != 0x16 || b[1] != 0x03 {
		return 0, false
	}
	recEnd := 5 + ((int(b[3]) << 8) | int(b[4]))
	if recEnd > len(b) || recEnd <= 5 {
		return 0, false
	}
	if b[5] != 0x01 {
		return 0, false
	}
	return recEnd, true
}

func dmWriteAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return net.ErrClosed
		}
	}
	return nil
}

func setNoDelayIfTCP(c net.Conn) {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			return
		}
		if rc, ok := c.(interface{ RawConn() net.Conn }); ok {
			next := rc.RawConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
}

func pickFragLen(lens []int, idx int) int {
	if len(lens) == 0 {
		return 0
	}
	if idx >= len(lens) {
		return lens[len(lens)-1]
	}
	return lens[idx]
}

// fragConn merges a split initial TLS ClientHello (up to 16KB / 30ms), optionally re-records
// it into smaller TLS plaintext records, then splits packet 1 into short TCP writes.
type fragConn struct {
	net.Conn
	spec      fragSpec
	mu        sync.Mutex
	firstDone bool
	closed    bool
	buf       []byte
	timer     *time.Timer
	gen       uint64
}

func newFragConn(c net.Conn, spec fragSpec) net.Conn {
	return &fragConn{Conn: c, spec: spec}
}

func (c *fragConn) RawConn() net.Conn {
	return c.Conn
}

func (c *fragConn) Splice() bool {
	return false
}

func (c *fragConn) sendFragmented(payload []byte) error {
	data := payload
	if recEnd, ok := isCompleteTLSClientHello(payload); ok && len(c.spec.recordLens) > 0 {
		body := payload[5:recEnd]
		out := make([]byte, 0, len(payload)+64)
		splitIdx := 0
		for from := 0; from < len(body); {
			step := pickFragLen(c.spec.recordLens, splitIdx)
			if step <= 0 {
				break
			}
			to := from + step
			if to > len(body) {
				to = len(body)
			}
			l := to - from
			out = append(out, payload[0], payload[1], payload[2], byte(l>>8), byte(l))
			out = append(out, body[from:to]...)
			from = to
			splitIdx++
		}
		if len(out) > 0 {
			if recEnd < len(payload) {
				out = append(out, payload[recEnd:]...)
			}
			data = out
		}
	} else if !c.spec.splitNonTLS {
		return dmWriteAll(c.Conn, payload)
	}

	if len(c.spec.tcpLens) == 0 {
		return dmWriteAll(c.Conn, data)
	}
	setNoDelayIfTCP(c.Conn)
	for from, splitNum := 0, 0; from < len(data); splitNum++ {
		step := pickFragLen(c.spec.tcpLens, splitNum)
		if step <= 0 {
			return dmWriteAll(c.Conn, data[from:])
		}
		to := from + step
		if to > len(data) || (c.spec.maxSplit > 0 && splitNum+1 >= c.spec.maxSplit) {
			to = len(data)
		}
		if err := dmWriteAll(c.Conn, data[from:to]); err != nil {
			return err
		}
		from = to
		if from < len(data) && c.spec.tcpDelay > 0 {
			time.Sleep(c.spec.tcpDelay)
		}
	}
	return nil
}

func (c *fragConn) flushTimer(gen uint64) {
	c.mu.Lock()
	if c.closed || c.firstDone || gen != c.gen || len(c.buf) == 0 {
		c.mu.Unlock()
		return
	}
	payload := c.buf
	c.buf = nil
	c.firstDone = true
	c.mu.Unlock()
	_ = c.sendFragmented(payload)
}

func (c *fragConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.firstDone {
		c.mu.Unlock()
		return c.Conn.Write(p)
	}
	if len(c.buf)+len(p) <= maxFallbackBuf {
		c.buf = append(c.buf, p...)
		if isPartialTLSRecord(c.buf) && len(c.buf) < maxFallbackBuf {
			if c.timer == nil {
				c.gen++
				gen := c.gen
				c.timer = time.AfterFunc(mergeIdleWait, func() { c.flushTimer(gen) })
			}
			c.mu.Unlock()
			return len(p), nil
		}
	} else {
		c.buf = append(c.buf, p...)
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.gen++
	payload := c.buf
	c.buf = nil
	c.firstDone = true
	c.mu.Unlock()

	if err := c.sendFragmented(payload); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *fragConn) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.gen++
	c.buf = nil
	c.mu.Unlock()
	return c.Conn.Close()
}

type fbState int

const (
	fbProbe fbState = iota
	fbDirect
	fbSwitching
	fbFallback
	fbClosed
)

// fallbackConn tries a direct TCP connection first (merging split ClientHello writes up to
// 16KB / 30ms). If the server returns no bytes before waitDur or resets/closes early, it
// transparently redials with the configured bypass wrapper and replays the buffered payload.
type fallbackConn struct {
	mu                 sync.Mutex
	state              fbState
	active             net.Conn
	redialFallback     func(ctx context.Context) (net.Conn, error)
	waitDur            time.Duration
	replayBuf          []byte
	sentToRaw          bool
	probeDeadline      time.Time
	savedReadDeadline  time.Time
	savedWriteDeadline time.Time
	closed             bool
	mergeTimer         *time.Timer
	mergeGen           uint64
	switchDone         chan struct{}
	switchErr          error
	baseCtx            context.Context
	fbCancel           context.CancelFunc
	fbPending          net.Conn
}

func newFallbackConn(baseCtx context.Context, raw net.Conn, waitDur time.Duration, redialFallback func(ctx context.Context) (net.Conn, error)) net.Conn {
	if waitDur <= 0 {
		waitDur = defaultFallbackWait
	}
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return &fallbackConn{
		state:          fbProbe,
		active:         raw,
		redialFallback: redialFallback,
		waitDur:        waitDur,
		baseCtx:        baseCtx,
	}
}

func (c *fallbackConn) Splice() bool {
	return false
}

func (c *fallbackConn) effectiveReadDeadlineLocked() time.Time {
	if c.state == fbProbe && c.sentToRaw && !c.probeDeadline.IsZero() {
		if c.savedReadDeadline.IsZero() || c.probeDeadline.Before(c.savedReadDeadline) {
			return c.probeDeadline
		}
	}
	return c.savedReadDeadline
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return go_errors.As(err, &ne) && ne.Timeout()
}

func (c *fallbackConn) switchFrom(old net.Conn) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.state == fbFallback {
		err := c.switchErr
		c.mu.Unlock()
		return err
	}
	if c.state == fbSwitching {
		done := c.switchDone
		c.mu.Unlock()
		<-done
		c.mu.Lock()
		err := c.switchErr
		c.mu.Unlock()
		return err
	}
	if c.state != fbProbe || c.active != old || len(c.replayBuf) == 0 {
		err := c.switchErr
		c.mu.Unlock()
		return err
	}

	c.state = fbSwitching
	if c.mergeTimer != nil {
		c.mergeTimer.Stop()
		c.mergeTimer = nil
	}
	c.mergeGen++
	snapshot := append([]byte(nil), c.replayBuf...)
	done := make(chan struct{})
	c.switchDone = done
	fbCtx, fbCancel := context.WithTimeout(c.baseCtx, 8*time.Second)
	c.fbCancel = fbCancel
	readDL := c.savedReadDeadline
	writeDL := c.savedWriteDeadline
	c.mu.Unlock()

	_ = old.Close()

	var (
		fb  net.Conn
		err error
	)
	fb, err = c.redialFallback(fbCtx)
	fbCancel()
	if err == nil {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			_ = fb.Close()
			err = net.ErrClosed
		} else {
			c.fbPending = fb
			c.mu.Unlock()
		}
	}
	if err == nil {
		if !writeDL.IsZero() {
			_ = fb.SetWriteDeadline(writeDL)
		}
		err = dmWriteAll(fb, snapshot)
	}
	if err == nil {
		_ = fb.SetReadDeadline(readDL)
		_ = fb.SetWriteDeadline(writeDL)
	}

	c.mu.Lock()
	c.fbCancel = nil
	c.fbPending = nil
	if err != nil {
		if fb != nil {
			_ = fb.Close()
		}
		c.switchErr = err
		c.state = fbClosed
		c.replayBuf = nil
		close(done)
		c.mu.Unlock()
		return err
	}
	if c.closed {
		_ = fb.Close()
		c.switchErr = net.ErrClosed
		c.state = fbClosed
		c.replayBuf = nil
		close(done)
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.active = fb
	c.state = fbFallback
	c.replayBuf = nil
	close(done)
	c.mu.Unlock()
	return nil
}

func (c *fallbackConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if c.state == fbSwitching {
			done := c.switchDone
			c.mu.Unlock()
			<-done
			continue
		}
		cur := c.active
		curState := c.state
		curSent := c.sentToRaw
		curHasBuf := len(c.replayBuf) > 0
		curProbeDL := c.probeDeadline
		curUserDL := c.savedReadDeadline
		c.mu.Unlock()

		n, err := cur.Read(p)
		if n > 0 {
			c.mu.Lock()
			if c.state == fbProbe && c.active == cur {
				c.state = fbDirect
				c.replayBuf = nil
				_ = cur.SetReadDeadline(c.savedReadDeadline)
			}
			c.mu.Unlock()
			return n, err
		}
		if err == nil {
			return 0, nil
		}

		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, err
		}
		if c.state == fbSwitching {
			done := c.switchDone
			c.mu.Unlock()
			<-done
			continue
		}
		if c.state == fbFallback && c.active != cur {
			c.mu.Unlock()
			continue
		}
		canSwitch := curState == fbProbe && c.state == fbProbe && c.active == cur && curSent && curHasBuf
		if canSwitch && isNetTimeout(err) {
			if !curUserDL.IsZero() && !curProbeDL.Before(curUserDL) {
				canSwitch = false
			}
		}
		c.mu.Unlock()

		if !canSwitch {
			return 0, err
		}
		if swErr := c.switchFrom(cur); swErr != nil {
			return 0, swErr
		}
	}
}

func (c *fallbackConn) flushMergeTimer(gen uint64) {
	c.mu.Lock()
	if c.closed || c.state != fbProbe || c.sentToRaw || gen != c.mergeGen || len(c.replayBuf) == 0 {
		c.mu.Unlock()
		return
	}
	cur := c.active
	toSend := append([]byte(nil), c.replayBuf...)
	c.sentToRaw = true
	c.probeDeadline = time.Now().Add(c.waitDur)
	_ = cur.SetReadDeadline(c.effectiveReadDeadlineLocked())
	c.mu.Unlock()

	if err := dmWriteAll(cur, toSend); err != nil {
		_ = c.switchFrom(cur)
	}
}

func (c *fallbackConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if c.state == fbSwitching {
			done := c.switchDone
			c.mu.Unlock()
			<-done
			continue
		}
		if c.state == fbDirect || c.state == fbFallback {
			cur := c.active
			c.mu.Unlock()
			return cur.Write(p)
		}
		if c.state == fbClosed {
			err := c.switchErr
			if err == nil {
				err = net.ErrClosed
			}
			c.mu.Unlock()
			return 0, err
		}

		cur := c.active
		if !c.sentToRaw {
			if len(c.replayBuf)+len(p) <= maxFallbackBuf {
				c.replayBuf = append(c.replayBuf, p...)
				if isPartialTLSRecord(c.replayBuf) && len(c.replayBuf) < maxFallbackBuf {
					if c.mergeTimer == nil {
						c.mergeGen++
						gen := c.mergeGen
						c.mergeTimer = time.AfterFunc(mergeIdleWait, func() { c.flushMergeTimer(gen) })
					}
					c.mu.Unlock()
					return len(p), nil
				}
				if c.mergeTimer != nil {
					c.mergeTimer.Stop()
					c.mergeTimer = nil
				}
				c.mergeGen++
				toSend := append([]byte(nil), c.replayBuf...)
				c.sentToRaw = true
				c.probeDeadline = time.Now().Add(c.waitDur)
				_ = cur.SetReadDeadline(c.effectiveReadDeadlineLocked())
				c.mu.Unlock()

				if err := dmWriteAll(cur, toSend); err != nil {
					if swErr := c.switchFrom(cur); swErr != nil {
						return 0, swErr
					}
				}
				return len(p), nil
			}
			// Payload exceeds replay buffer: commit directly without fallback buffering.
			if c.mergeTimer != nil {
				c.mergeTimer.Stop()
				c.mergeTimer = nil
			}
			c.mergeGen++
			pending := c.replayBuf
			c.replayBuf = nil
			c.state = fbDirect
			_ = cur.SetReadDeadline(c.savedReadDeadline)
			c.mu.Unlock()
			if len(pending) > 0 {
				if err := dmWriteAll(cur, pending); err != nil {
					return 0, err
				}
			}
			return cur.Write(p)
		}

		// Second chunk before first byte from server.
		if len(c.replayBuf)+len(p) <= maxFallbackBuf {
			c.replayBuf = append(c.replayBuf, p...)
			c.mu.Unlock()
			if err := dmWriteAll(cur, p); err != nil {
				if swErr := c.switchFrom(cur); swErr != nil {
					return 0, swErr
				}
			}
			return len(p), nil
		}

		c.replayBuf = nil
		c.state = fbDirect
		_ = cur.SetReadDeadline(c.savedReadDeadline)
		c.mu.Unlock()
		return cur.Write(p)
	}
}

func (c *fallbackConn) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.mergeTimer != nil {
		c.mergeTimer.Stop()
		c.mergeTimer = nil
	}
	c.mergeGen++
	cancel := c.fbCancel
	pending := c.fbPending
	cur := c.active
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if pending != nil {
		_ = pending.Close()
	}
	if cur != nil {
		return cur.Close()
	}
	return nil
}

func (c *fallbackConn) LocalAddr() net.Addr {
	c.mu.Lock()
	cur := c.active
	c.mu.Unlock()
	if cur != nil {
		return cur.LocalAddr()
	}
	return nil
}

func (c *fallbackConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	cur := c.active
	c.mu.Unlock()
	if cur != nil {
		return cur.RemoteAddr()
	}
	return nil
}

func (c *fallbackConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.savedReadDeadline = t
	c.savedWriteDeadline = t
	cur := c.active
	readDL := c.effectiveReadDeadlineLocked()
	c.mu.Unlock()
	if cur == nil {
		return nil
	}
	err1 := cur.SetReadDeadline(readDL)
	err2 := cur.SetWriteDeadline(t)
	if err1 != nil {
		return err1
	}
	return err2
}

func (c *fallbackConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.savedReadDeadline = t
	cur := c.active
	readDL := c.effectiveReadDeadlineLocked()
	c.mu.Unlock()
	if cur == nil {
		return nil
	}
	return cur.SetReadDeadline(readDL)
}

func (c *fallbackConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.savedWriteDeadline = t
	cur := c.active
	c.mu.Unlock()
	if cur == nil {
		return nil
	}
	return cur.SetWriteDeadline(t)
}
'''

SYSTEM_DIALER_WRAPPER = r'''
var alfredUDPWarning sync.Once

func wrapDialModeConn(conn net.Conn, opts *dialModeOptions, redialPlain func() (net.Conn, error)) net.Conn {
	if opts == nil {
		return conn
	}
	if opts.alfred != nil {
		if opts.alfred.Mode == alfredsni.ModeDirect {
			return conn
		}
		return alfredsni.NewConn(conn, *opts.alfred, redialPlain)
	}
	out := conn
	if opts.frag != nil {
		out = newFragConn(out, *opts.frag)
	}
	var oob []byte
	if addrIsIPv6(conn.RemoteAddr()) {
		oob = opts.oobV6
	} else {
		oob = opts.oobV4
	}
	if len(oob) > 0 {
		out = newOOBConn(out, oob)
	}
	return out
}

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	var dialOpts *dialModeOptions
	if dialMode := sockopt.GetDialMode(); dialMode != "" {
		opts, err := parseDialMode(dialMode)
		if err != nil {
			return nil, err
		}
		dialOpts = opts
	}

	conn, err := d.DialInitial(ctx, src, dest, sockopt)
	if err != nil {
		return conn, err
	}

	if dialOpts == nil || isPrivateOrLocalDest(dest) {
		return conn, nil
	}
	if dest.Network != net.Network_TCP {
		active := dialOpts
		if active.fallback != nil {
			active = active.fallback
		}
		if active.alfred != nil && active.alfred.Mode != alfredsni.ModeDirect {
			alfredUDPWarning.Do(func() {
				errors.LogWarning(ctx, `dialMode AlfredSni acts on TCP only: UDP/QUIC connections are sent untouched`)
			})
		}
		return conn, nil
	}

	baseCtx := context.WithoutCancel(ctx)
	redialPlain := func() (net.Conn, error) {
		rctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
		defer cancel()
		return d.DialInitial(rctx, src, dest, sockopt)
	}
	if dialOpts.fallback != nil {
		fbOpts := dialOpts.fallback
		redialFallback := func(fbCtx context.Context) (net.Conn, error) {
			fbConn, fbErr := d.DialInitial(fbCtx, src, dest, sockopt)
			if fbErr != nil {
				return nil, fbErr
			}
			return wrapDialModeConn(fbConn, fbOpts, redialPlain), nil
		}
		return newFallbackConn(baseCtx, conn, dialOpts.fallbackWait, redialFallback), nil
	}
	return wrapDialModeConn(conn, dialOpts, redialPlain), nil
}

func (d *DefaultSystemDialer) DialInitial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {'''


def clone_shallow(repo_url, ref, dest_dir):
    if os.path.exists(dest_dir):
        shutil.rmtree(dest_dir)
    if re.fullmatch(r"[0-9a-f]{7,39}", ref):
        subprocess.run(["git", "clone", "-q", "--depth", "50", repo_url, dest_dir], check=True)
        subprocess.run(["git", "-C", dest_dir, "checkout", "-q", "--detach", ref], check=True)
    else:
        os.makedirs(dest_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q", dest_dir], check=True)
        subprocess.run(["git", "-C", dest_dir, "remote", "add", "origin", repo_url], check=True)
        subprocess.run(["git", "-C", dest_dir, "fetch", "-q", "--depth", "1", "origin", ref], check=True)
        subprocess.run(["git", "-C", dest_dir, "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)


def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <THRONE_DIR>", file=sys.stderr)
        sys.exit(1)

    throne_dir = os.path.abspath(sys.argv[1])
    go_mod_path = os.path.join(throne_dir, "core", "go.mod")
    with open(go_mod_path, "r", encoding="utf-8") as f:
        go_mod = f.read()

    m = re.search(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+v\S+-([0-9a-f]+)",
        go_mod,
    )
    if not m:
        raise RuntimeError("Could not find throneproj/xray-core replace directive in core/go.mod")
    xray_rev = m.group(1)
    print(f"Patching throneproj/xray-core ({xray_rev}) with original AlfredSni Go engine...")

    xray_dir = os.path.join(throne_dir, "xray-core-patched")
    clone_shallow("https://github.com/throneproj/xray-core", xray_rev, xray_dir)

    # 1. Write original AlfredSni package + dialMode files
    ti_dir = os.path.join(xray_dir, "transport", "internet")
    write_file(os.path.join(ti_dir, "alfredsni", "prefix_cache.go"), PREFIX_CACHE_GO)
    write_file(os.path.join(ti_dir, "alfredsni", "tls_craft.go"), TLS_CRAFT_GO)
    write_file(os.path.join(ti_dir, "alfredsni", "conn.go"), CONN_GO)
    write_file(os.path.join(ti_dir, "alfredsni", "conn_linux.go"), CONN_LINUX_GO)
    write_file(os.path.join(ti_dir, "alfredsni", "conn_other.go"), CONN_OTHER_GO)
    write_file(os.path.join(ti_dir, "dialmode.go"), DIALMODE_GO)
    write_file(os.path.join(ti_dir, "dialmode_conn.go"), DIALMODE_CONN_GO)
    write_file(os.path.join(ti_dir, "dialmode_fallback.go"), DIALMODE_FALLBACK_GO)
    write_file(os.path.join(ti_dir, "dialmode_oob_unix.go"), DIALMODE_OOB_UNIX_GO)
    write_file(os.path.join(ti_dir, "dialmode_oob_other.go"), DIALMODE_OOB_OTHER_GO)
    write_file(os.path.join(ti_dir, "dialmode_proto.go"), DIALMODE_PROTO_GO)

    # 2. infra/conf/transport_sockopt.go
    sockopt_go = os.path.join(xray_dir, "infra", "conf", "transport_sockopt.go")
    with open(sockopt_go, "r", encoding="utf-8") as f:
        s = f.read()
    assert '\tTCPUserTimeout        int32' in s, "TCPUserTimeout field not found"
    s = s.replace(
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n',
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n\tDialMode              string                 `json:"dialMode"`\n',
        1,
    )
    anchor = '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n'
    assert anchor in s, "TcpUserTimeout assignment not found in transport_sockopt.go"
    s = s.replace(
        anchor,
        '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n\t\tDialMode:             c.DialMode,\n',
        1,
    )
    ret_idx = s.rfind('return &internet.SocketConfig{', 0, s.index('DialMode:             c.DialMode'))
    if ret_idx >= 0:
        brace_start = s.index('{', ret_idx)
        depth = 0
        end_idx = -1
        for i in range(brace_start, len(s)):
            if s[i] == '{':
                depth += 1
            elif s[i] == '}':
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
        assert end_idx > brace_start, "Could not find closing brace of SocketConfig literal in transport_sockopt.go"
        s = (
            s[:ret_idx]
            + 'return (&internet.SocketConfig{'
            + s[brace_start + 1 : end_idx + 1]
            + ').WithDialMode(c.DialMode)'
            + s[end_idx + 1 :]
        )
    else:
        raise RuntimeError("Could not locate return &internet.SocketConfig{ in transport_sockopt.go")
    with open(sockopt_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 3. transport/internet/config.pb.go
    pb_go = os.path.join(xray_dir, "transport", "internet", "config.pb.go")
    with open(pb_go, "r", encoding="utf-8") as f:
        s = f.read()
    target_pb = '\tTcpUserTimeout             int32                `protobuf:"varint,16,opt,name=tcp_user_timeout,json=tcpUserTimeout,proto3" json:"tcp_user_timeout,omitempty"`\n'
    assert target_pb in s, "TcpUserTimeout field not found in config.pb.go"
    s = s.replace(
        target_pb,
        target_pb + '\tDialMode                   string               `json:"dialMode,omitempty"`\n',
        1,
    )
    getter_anchor = 'func (x *SocketConfig) GetTcpUserTimeout() int32 {'
    assert getter_anchor in s, "GetTcpUserTimeout getter not found in config.pb.go"
    s = s.replace(
        getter_anchor,
        'func (x *SocketConfig) GetDialMode() string {\n\tif x != nil {\n\t\tif x.DialMode != "" {\n\t\t\treturn x.DialMode\n\t\t}\n\t\treturn x.readDialModeFromUnknown()\n\t}\n\treturn ""\n}\n\n' + getter_anchor,
        1,
    )
    with open(pb_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 4. transport/internet/system_dialer.go
    dialer_go = os.path.join(xray_dir, "transport", "internet", "system_dialer.go")
    with open(dialer_go, "r", encoding="utf-8") as f:
        s = f.read()
    assert '\t"sync"\n' in s, "sync import not found in system_dialer.go"
    s = s.replace(
        '\t"github.com/xtls/xray-core/features/outbound"\n',
        '\t"github.com/xtls/xray-core/features/outbound"\n\t"github.com/xtls/xray-core/transport/internet/alfredsni"\n',
        1,
    )
    dial_sig = 'func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {'
    assert dial_sig in s, "DefaultSystemDialer.Dial signature not found"
    s = s.replace(dial_sig, SYSTEM_DIALER_WRAPPER, 1)
    with open(dialer_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 5. transport/internet/tls/tls.go
    tls_go = os.path.join(xray_dir, "transport", "internet", "tls", "tls.go")
    with open(tls_go, "r", encoding="utf-8") as f:
        s = f.read()
    if '\t"bytes"\n' not in s:
        s = s.replace('\t"context"\n', '\t"bytes"\n\t"context"\n', 1)
    uclient_target = 'func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {\n\tutlsConn := utls.UClient(c, copyConfig(config), *fingerprint)\n\treturn &UConn{UConn: utlsConn}\n}'
    assert uclient_target in s, "UClient not found in tls.go"
    s = s.replace(
        uclient_target,
        TLS_EMBED_DECOY_GO + '\nfunc UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {\n\tutlsConn := utls.UClient(c, copyConfig(config), *fingerprint)\n\tEmbedDecoy(c, utlsConn)\n\treturn &UConn{UConn: utlsConn}\n}',
        1,
    )
    with open(tls_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 6. transport/internet/reality/reality.go
    reality_go = os.path.join(xray_dir, "transport", "internet", "reality", "reality.go")
    with open(reality_go, "r", encoding="utf-8") as f:
        s = f.read()
    reality_target = '\tuConn.UConn = utls.UClient(c, utlsConfig, *fingerprint)\n'
    assert reality_target in s, "uConn.UConn = utls.UClient not found in reality.go"
    s = s.replace(
        reality_target,
        reality_target + '\ttls.EmbedDecoy(c, uConn.UConn)\n',
        1,
    )
    with open(reality_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 7. Point core/go.mod replace to ../xray-core-patched
    go_mod_new = re.sub(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+\S+",
        "replace github.com/xtls/xray-core => ../xray-core-patched",
        go_mod,
        count=1,
    )
    assert go_mod_new != go_mod, "Failed to update core/go.mod replace directive"
    with open(go_mod_path, "w", encoding="utf-8") as f:
        f.write(go_mod_new)
    print("Successfully integrated original AlfredSni Go engine into xray-core!")


if __name__ == "__main__":
    main()
