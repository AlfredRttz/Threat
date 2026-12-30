#!/usr/bin/env python3
"""Patch throneproj/xray-core inside ThroneCore build with our original AlfredSni
Go engine + dialMode (alfredsni / split / oob / ttl / Decoy222-compat).

Zero external cloning of parsa222/Xray-core — all decoy, memfd/vmsplice page-swap,
active hop probing, TCP_INFO pacing, prefix-cache, IP_OPTIONS/TCP_MD5SIG fallback,
SNI-split fallback, and protobuf-carrier code is generated inline.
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
	hopCacheTTL    = 15 * time.Minute
	dropCooldown   = 5 * time.Minute
	splitBackoff   = 5 * time.Minute

	dropKindTTL   = 0
	dropKindIPOpt = 1
	dropKindMD5   = 2
	dropKindCount = 3
)

type prefixEntry struct {
	prefix        netip.Prefix
	hop           int
	hopAt         time.Time
	ttl           int
	fails         [dropKindCount]int
	cooldownUntil [dropKindCount]time.Time
	splitUntil    time.Time
	updatedAt     time.Time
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
	var ip net.Addr = addr
	var parsed netip.Addr
	switch a := ip.(type) {
	case *net.TCPAddr:
		if a == nil {
			return netip.Prefix{}, false
		}
		var ok bool
		parsed, ok = netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Prefix{}, false
		}
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return netip.Prefix{}, false
		}
		var perr error
		parsed, perr = netip.ParseAddr(host)
		if perr != nil {
			return netip.Prefix{}, false
		}
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		p, err := parsed.Prefix(24)
		return p, err == nil
	}
	if parsed.Is6() {
		p, err := parsed.Prefix(48)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

func (c *PrefixCache) findLocked(pfx netip.Prefix) *prefixEntry {
	for i := range c.entries {
		if c.entries[i].prefix == pfx {
			return &c.entries[i]
		}
	}
	return nil
}

func (c *PrefixCache) findOrAllocLocked(pfx netip.Prefix, defaultTTL int, now time.Time) *prefixEntry {
	if e := c.findLocked(pfx); e != nil {
		return e
	}
	oldest := 0
	for i := range c.entries {
		if c.entries[i].updatedAt.Before(c.entries[oldest].updatedAt) {
			oldest = i
		}
	}
	if len(c.entries) < prefixCacheCap {
		c.entries = append(c.entries, prefixEntry{
			prefix:    pfx,
			ttl:       clampTTL(defaultTTL),
			updatedAt: now,
		})
		return &c.entries[len(c.entries)-1]
	}
	c.entries[oldest] = prefixEntry{
		prefix:    pfx,
		ttl:       clampTTL(defaultTTL),
		updatedAt: now,
	}
	return &c.entries[oldest]
}

// CachedHop returns the cached hop count for addr's prefix if still fresh.
func (c *PrefixCache) CachedHop(addr net.Addr) (int, bool) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return 0, false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findLocked(pfx)
	if e == nil || e.hopAt.IsZero() || now.Sub(e.hopAt) >= hopCacheTTL {
		return 0, false
	}
	return e.hop, true
}

// StoreHop records the measured hop count and derives a safe initial decoy TTL.
func (c *PrefixCache) StoreHop(addr net.Addr, hop int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, DefaultTTL, now)
	firstHop := e.hopAt.IsZero()
	e.hop = hop
	e.hopAt = now
	if hop >= 2 {
		safe := hop - 2
		if safe < 2 {
			safe = 1
		}
		if safe > 32 {
			safe = 32
		}
		if firstHop || e.ttl <= 0 || e.ttl >= hop || e.ttl > safe+1 {
			e.ttl = safe
		}
	}
	e.updatedAt = now
}

// TTL returns the learned low TTL for addr's prefix (/24 IPv4, /48 IPv6), or defaultTTL.
func (c *PrefixCache) TTL(addr net.Addr, defaultTTL int) int {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return clampTTL(defaultTTL)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findLocked(pfx)
	if e != nil && e.ttl >= 1 && e.ttl <= 32 {
		return e.ttl
	}
	return clampTTL(defaultTTL)
}

// DropUsable reports whether dropKind is outside cooldown for addr's prefix.
func (c *PrefixCache) DropUsable(addr net.Addr, kind int) bool {
	if kind < 0 || kind >= dropKindCount {
		return false
	}
	pfx, ok := extractPrefix(addr)
	if !ok {
		return true
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findLocked(pfx)
	if e == nil {
		return true
	}
	if e.cooldownUntil[kind].IsZero() {
		return true
	}
	if now.Before(e.cooldownUntil[kind]) {
		return false
	}
	// Cooldown elapsed: allow re-probing this drop mechanism.
	e.cooldownUntil[kind] = time.Time{}
	e.fails[kind] = 0
	return true
}

// PrefersSplit reports whether all decoy drop methods are currently cooling down.
func (c *PrefixCache) PrefersSplit(addr net.Addr) bool {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findLocked(pfx)
	if e == nil || e.splitUntil.IsZero() {
		return false
	}
	if now.Before(e.splitUntil) {
		return true
	}
	// Backoff expired: re-probe decoy drop methods.
	e.splitUntil = time.Time{}
	return false
}

// RecordSuccess records a healthy handshake attempt for addr's prefix.
func (c *PrefixCache) RecordSuccess(addr net.Addr, usedDrop bool, kind int, ttlUsed int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, clampTTL(ttlUsed), now)
	if usedDrop && kind >= 0 && kind < dropKindCount {
		if kind == dropKindTTL && ttlUsed >= 1 && ttlUsed <= 32 {
			e.ttl = ttlUsed
		}
		e.fails[kind] = 0
		e.cooldownUntil[kind] = time.Time{}
		e.splitUntil = time.Time{}
	}
	e.updatedAt = now
}

// RecordReached records that a decoy actually reached the remote server (TTL too high or drop ignored).
func (c *PrefixCache) RecordReached(addr net.Addr, kind int, ttlUsed int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, clampTTL(ttlUsed), now)
	if kind == dropKindTTL {
		if ttlUsed > 2 {
			next := ttlUsed - 1
			if ttlUsed >= 6 {
				next = ttlUsed - 2
			}
			if next < 2 {
				next = 2
			}
			e.ttl = next
			e.fails[dropKindTTL] = 0
		} else {
			e.cooldownUntil[dropKindTTL] = now.Add(dropCooldown)
		}
	} else if kind >= 0 && kind < dropKindCount {
		e.cooldownUntil[kind] = now.Add(dropCooldown)
	}
	e.updatedAt = now
}

// RecordDropFail records a failed decoy drop attempt for addr's prefix.
func (c *PrefixCache) RecordDropFail(addr net.Addr, kind int, ttlUsed int) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, clampTTL(ttlUsed), now)
	if kind >= 0 && kind < dropKindCount {
		e.fails[kind]++
		if e.fails[kind] >= 2 {
			e.cooldownUntil[kind] = now.Add(dropCooldown)
		}
	}
	e.updatedAt = now
}

// RecordSplitBackoff temporarily switches addr's prefix to SNI-split after all drop methods failed.
func (c *PrefixCache) RecordSplitBackoff(addr net.Addr) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findOrAllocLocked(pfx, DefaultTTL, now)
	e.splitUntil = now.Add(splitBackoff)
	e.updatedAt = now
}

// ClearCooldowns resets drop cooldowns so auto mode can re-probe cleanly.
func (c *PrefixCache) ClearCooldowns(addr net.Addr) {
	pfx, ok := extractPrefix(addr)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.findLocked(pfx)
	if e == nil {
		return
	}
	for i := range e.fails {
		e.fails[i] = 0
		e.cooldownUntil[i] = time.Time{}
	}
	e.splitUntil = time.Time{}
}

func clampTTL(v int) int {
	if v < 1 {
		return DefaultTTL
	}
	if v > 32 {
		return 32
	}
	return v
}
'''

TLS_CRAFT_GO = r'''package alfredsni

import (
	"bytes"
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

// ExtractSessionID returns a copy of the legacy_session_id from a TLS ClientHello or ServerHello record.
func ExtractSessionID(buf []byte) ([]byte, bool) {
	if len(buf) < 44 || buf[0] != 0x16 || buf[1] != 0x03 {
		return nil, false
	}
	if buf[5] != 0x01 && buf[5] != 0x02 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	end := 5 + recLen
	if end > len(buf) {
		end = len(buf)
	}
	off := 9 + 2 + 32
	if off+1 > end {
		return nil, false
	}
	sidLen := int(buf[off])
	off++
	if sidLen == 0 || off+sidLen > end {
		return nil, false
	}
	out := make([]byte, sidLen)
	copy(out, buf[off:off+sidLen])
	return out, true
}

// SecondClientHelloOffset locates a second ClientHello sent after a TLS 1.3 HelloRetryRequest,
// skipping an optional leading 6-byte ChangeCipherSpec record. Returns -1 if not present.
func SecondClientHelloOffset(buf []byte) int {
	off := 0
	if len(buf) >= 6 && buf[0] == 0x14 && buf[1] == 0x03 && buf[2] == 0x03 && buf[3] == 0x00 && buf[4] == 0x01 {
		off = 6
	}
	if len(buf)-off >= 44 && buf[off] == 0x16 && buf[off+1] == 0x03 && buf[off+5] == 0x01 {
		return off
	}
	return -1
}

// IsChangeCipherSpec reports whether buf is solely a TLS ChangeCipherSpec record.
func IsChangeCipherSpec(buf []byte) bool {
	return len(buf) == 6 && buf[0] == 0x14 && buf[1] == 0x03 && buf[3] == 0x00 && buf[4] == 0x01
}

// PadClientHello extends a single-record TLS ClientHello to exact length targetLen using
// RFC 7685 padding (expanding an existing 0x0015 extension when present, or appending one).
// Returns nil if exact padding is impossible (e.g. gap 1..3 without existing padding, or PSK last).
func PadClientHello(raw []byte, targetLen int) []byte {
	if len(raw) == targetLen {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out
	}
	if len(raw) > targetLen || targetLen > 16384 || len(raw) < 46 {
		return nil
	}
	if raw[0] != 0x16 || raw[1] != 0x03 || raw[5] != 0x01 {
		return nil
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if 5+recLen != len(raw) {
		return nil
	}
	hsLen := int(raw[6])<<16 | int(raw[7])<<8 | int(raw[8])
	if 9+hsLen != len(raw) {
		return nil
	}
	off := 9 + 2 + 32
	if off+1 > len(raw) {
		return nil
	}
	sidLen := int(raw[off])
	off += 1 + sidLen
	if off+2 > len(raw) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2 + csLen
	if off+1 > len(raw) {
		return nil
	}
	compLen := int(raw[off])
	off += 1 + compLen
	if off+2 > len(raw) {
		return nil
	}
	extTotalOff := off
	extTotal := int(binary.BigEndian.Uint16(raw[extTotalOff : extTotalOff+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd != len(raw) {
		return nil
	}

	delta := targetLen - len(raw)
	padExtOff := -1
	padExtLen := 0
	for p := off; p+4 <= extEnd; {
		etype := binary.BigEndian.Uint16(raw[p : p+2])
		elen := int(binary.BigEndian.Uint16(raw[p+2 : p+4]))
		if p+4+elen > extEnd {
			return nil
		}
		if etype == 0x0029 {
			// pre_shared_key must remain the final extension in TLS 1.3.
			return nil
		}
		if etype == 0x0015 {
			padExtOff = p
			padExtLen = elen
		}
		p += 4 + elen
	}

	var out []byte
	if padExtOff >= 0 {
		insertAt := padExtOff + 4 + padExtLen
		out = make([]byte, 0, targetLen)
		out = append(out, raw[:insertAt]...)
		out = append(out, make([]byte, delta)...)
		out = append(out, raw[insertAt:]...)
		binary.BigEndian.PutUint16(out[padExtOff+2:padExtOff+4], uint16(padExtLen+delta))
	} else {
		if delta < 4 {
			return nil
		}
		padData := delta - 4
		out = make([]byte, 0, targetLen)
		out = append(out, raw...)
		out = append(out, 0x00, 0x15, byte(padData>>8), byte(padData))
		out = append(out, make([]byte, padData)...)
	}

	newRecLen := recLen + delta
	newHsLen := hsLen + delta
	newExtTotal := extTotal + delta
	binary.BigEndian.PutUint16(out[3:5], uint16(newRecLen))
	out[6] = byte(newHsLen >> 16)
	out[7] = byte(newHsLen >> 8)
	out[8] = byte(newHsLen)
	binary.BigEndian.PutUint16(out[extTotalOff:extTotalOff+2], uint16(newExtTotal))
	if len(out) != targetLen {
		return nil
	}
	return out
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

	exts := make([]byte, 0, 320)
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

		// key_share (GREASE 1-byte + X25519 32-byte random public share)
		var ksRand [33]byte
		_, _ = rand.Read(ksRand[:])
		exts = appendU16(exts, 0x0033)
		exts = appendU16(exts, 2+5+36)
		exts = appendU16(exts, 5+36)
		exts = appendU16(exts, greaseGrp)
		exts = appendU16(exts, 1)
		exts = append(exts, ksRand[0])
		exts = appendU16(exts, 0x001d)
		exts = appendU16(exts, 32)
		exts = append(exts, ksRand[1:33]...)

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

// BuildDecoyHello builds a Chrome/GREASE TLS 1.3 ClientHello decoy (with X25519 key_share)
// of exact length targetLen. Falls back to a compact ClientHello when targetLen is small.
func BuildDecoyHello(fakeSNI string, targetLen int, realSID []byte) []byte {
	for i := 0; i < 3; i++ {
		out := buildDecoyInner(fakeSNI, targetLen, true)
		if len(out) == targetLen {
			if sid, ok := ExtractSessionID(out); !ok || !bytes.Equal(sid, realSID) {
				return out
			}
			continue
		}
		break
	}
	return buildDecoyInner(fakeSNI, targetLen, false)
}
'''

CONN_GO = r'''package alfredsni

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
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

// Controller lets callers attach platform socket hooks (e.g. Android VpnService.protect)
// to hop-probe sockets created by AlfredSni.
type Controller = func(network, address string, c syscall.RawConn) error

// Config configures AlfredSni evasion for a single TCP connection.
type Config struct {
	Mode        string
	FakeSNI     string
	TTL         int
	AutoTTL     bool
	Strict      bool
	ForceDrop   int // -1 = auto, else dropKindTTL/dropKindIPOpt/dropKindMD5
	SplitDelay  time.Duration
	SplitChunk  int
	Controllers []Controller
	LogInfo     func(msg string)
	LogWarn     func(msg string)
}

type sendResult struct {
	kind       int
	ttlUsed    int
	ttlTooHigh bool
	queued     bool
	err        error
}

// Conn wraps a TCP net.Conn and applies AlfredSni decoy page-swap / SNI-split on TLS ClientHello.
type Conn struct {
	net.Conn
	cfg        Config
	redial     func() (net.Conn, error)
	mu         sync.Mutex
	phase      int // 0=before first write, 1=after first hello (allow HRR), 2=passthrough
	decoyBuild func(name string, below int) []byte
	cache      *PrefixCache
	decoySID   atomic.Pointer[[]byte]
	reported   atomic.Bool
	activeKind atomic.Int32
	activeTTL  atomic.Int32
	closing    atomic.Bool
}

// NewConn creates an AlfredSni wrapper around c.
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
	if cfg.ForceDrop < -1 || cfg.ForceDrop >= dropKindCount {
		cfg.ForceDrop = -1
	}
	return &Conn{
		Conn:   c,
		cfg:    cfg,
		redial: redial,
		cache:  defaultCache,
	}
}

func (c *Conn) logInfo(msg string) {
	if c.cfg.LogInfo != nil {
		c.cfg.LogInfo(msg)
	}
}

func (c *Conn) logWarn(msg string) {
	if c.cfg.LogWarn != nil {
		c.cfg.LogWarn(msg)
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

func (c *Conn) Close() error {
	c.closing.Store(true)
	return c.Conn.Close()
}

func (c *Conn) buildDecoy(fakeSNI string, realHello []byte) []byte {
	targetLen := len(realHello)
	realSID, _ := ExtractSessionID(realHello)
	c.mu.Lock()
	fn := c.decoyBuild
	c.mu.Unlock()

	if fn != nil {
		if raw := fn(fakeSNI, targetLen+1); len(raw) > 0 && len(raw) <= targetLen {
			if padded := PadClientHello(raw, targetLen); len(padded) == targetLen {
				if sid, ok := ExtractSessionID(padded); !ok || !bytes.Equal(sid, realSID) {
					return padded
				}
			}
		}
	}
	if decoy := BuildDecoyHello(fakeSNI, targetLen, realSID); len(decoy) == targetLen {
		return decoy
	}
	// If custom fakeSNI was too long for targetLen, fall back to a short built-in CDN SNI.
	for i := 0; i < 4; i++ {
		alt := PickDefaultSNI()
		if alt == fakeSNI {
			continue
		}
		if decoy := BuildDecoyHello(alt, targetLen, realSID); len(decoy) == targetLen {
			return decoy
		}
	}
	return nil
}

func (c *Conn) reportReached(addr net.Addr, kind int, ttlUsed int, reason string) {
	if !c.reported.CompareAndSwap(false, true) {
		return
	}
	c.logWarn(fmt.Sprintf("alfredsni: decoy (%s, ttl=%d) reached %v (%s)", dropKindName(kind), ttlUsed, addr, reason))
	c.cache.RecordReached(addr, kind, ttlUsed)
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if sid := c.decoySID.Load(); sid != nil && (n >= 44 || p[0] != 0x16) {
			if c.decoySID.CompareAndSwap(sid, nil) {
				if rsid, ok := ExtractSessionID(p[:n]); ok && bytes.Equal(rsid, *sid) {
					c.reportReached(c.Conn.RemoteAddr(), int(c.activeKind.Load()), int(c.activeTTL.Load()), "TLS 1.3 ServerHello echoed decoy SessionID")
				}
			}
		}
	}
	return n, err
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

func (c *Conn) pickDrop(dst net.Conn) (kind int, ttl int, ok bool) {
	isV6 := isNativeIPv6(dst.RemoteAddr())
	if c.cfg.ForceDrop >= 0 {
		if !dropSupported(c.cfg.ForceDrop, isV6) {
			return 0, 0, false
		}
		t := c.cfg.TTL
		if c.cfg.AutoTTL && c.cfg.ForceDrop == dropKindTTL {
			t = c.resolveAutoTTL(dst)
		}
		return c.cfg.ForceDrop, clampTTL(t), true
	}

	if c.cfg.Mode == ModeMirage {
		t := c.cfg.TTL
		if c.cfg.AutoTTL {
			t = c.resolveAutoTTL(dst)
		}
		return dropKindTTL, clampTTL(t), true
	}

	// Auto mode: try TTL (with active hop probing), then IP_OPTIONS (IPv4), then TCP_MD5SIG.
	candidates := []int{dropKindTTL, dropKindIPOpt, dropKindMD5}
	for round := 0; round < 2; round++ {
		for _, k := range candidates {
			if !dropSupported(k, isV6) || !c.cache.DropUsable(dst.RemoteAddr(), k) {
				continue
			}
			if k == dropKindTTL {
				return dropKindTTL, c.resolveAutoTTL(dst), true
			}
			return k, 0, true
		}
		if round == 0 {
			// If called when all cooldowns elapsed or none matched yet, clear once and stop if still unusable.
			if c.cache.PrefersSplit(dst.RemoteAddr()) {
				return 0, 0, false
			}
			c.cache.ClearCooldowns(dst.RemoteAddr())
		}
	}
	return 0, 0, false
}

func (c *Conn) resolveAutoTTL(dst net.Conn) int {
	addr := dst.RemoteAddr()
	if hop, fresh := c.cache.CachedHop(addr); fresh {
		if hop >= 2 {
			return c.cache.TTL(addr, max(2, min(32, hop-2)))
		}
		return c.cache.TTL(addr, c.cfg.TTL)
	}
	if hop := measureHop(dst, c.cfg.Controllers, c.logWarn); hop > 0 {
		c.cache.StoreHop(addr, hop)
		c.logInfo(fmt.Sprintf("alfredsni: measured hop=%d for %v", hop, addr))
		if hop >= 2 {
			return c.cache.TTL(addr, max(2, min(32, hop-2)))
		}
	} else {
		c.cache.StoreHop(addr, 0)
		c.logInfo(fmt.Sprintf("alfredsni: hop probe returned 0 for %v, using ttl=%d", addr, c.cache.TTL(addr, c.cfg.TTL)))
	}
	return c.cache.TTL(addr, c.cfg.TTL)
}

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	phase := c.phase
	if phase >= 2 || len(b) == 0 || len(b) > 16384 || c.cfg.Mode == ModeDirect {
		dst := c.Conn
		c.mu.Unlock()
		return dst.Write(b)
	}
	if phase == 1 {
		if IsChangeCipherSpec(b) {
			dst := c.Conn
			c.mu.Unlock()
			return dst.Write(b)
		}
		c.phase = 2
		off := SecondClientHelloOffset(b)
		dst := c.Conn
		c.mu.Unlock()
		if off < 0 {
			return dst.Write(b)
		}
		if off > 0 {
			if err := writeAll(dst, b[:off]); err != nil {
				return 0, err
			}
		}
		if err := c.sendSpoofed(dst, b[off:], false); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	c.phase = 1
	dst := c.Conn
	c.mu.Unlock()

	info := ParseClientHello(b)
	if !info.IsClientHello {
		return dst.Write(b)
	}
	if err := c.sendSpoofed(dst, b, true); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) fallbackSplit(dst net.Conn, b []byte, info ClientHelloInfo, reason string, allowRedial bool) error {
	if c.cfg.Strict {
		_ = dst.Close()
		err := fmt.Errorf("alfredsni strict: %s", reason)
		c.logWarn(err.Error())
		return err
	}
	c.logWarn(fmt.Sprintf("alfredsni: falling back to SNI-split for %v (%s)", dst.RemoteAddr(), reason))
	target := dst
	if allowRedial && c.redial != nil {
		if fresh, err := c.redial(); err == nil {
			_ = dst.Close()
			c.mu.Lock()
			c.Conn = fresh
			c.mu.Unlock()
			target = fresh
		}
	}
	if err := c.writeSNISplit(target, b, info); err != nil {
		return err
	}
	c.cache.RecordSuccess(target.RemoteAddr(), false, -1, c.cfg.TTL)
	return nil
}

func (c *Conn) sendSpoofed(dst net.Conn, b []byte, isFirst bool) error {
	info := ParseClientHello(b)
	if !info.IsClientHello {
		return writeAll(dst, b)
	}
	if c.cfg.Mode == ModeSplit {
		if err := c.writeSNISplit(dst, b, info); err != nil {
			return err
		}
		c.cache.RecordSuccess(dst.RemoteAddr(), false, -1, c.cfg.TTL)
		return nil
	}
	if c.cfg.Mode == ModeAuto && c.cfg.ForceDrop < 0 && c.cache.PrefersSplit(dst.RemoteAddr()) {
		return c.fallbackSplit(dst, b, info, "prefix in split backoff", false)
	}
	if incompatible, why := checkSocketIncompatible(dst); incompatible {
		return c.fallbackSplit(dst, b, info, why, false)
	}

	fakeSNI := c.cfg.FakeSNI
	if fakeSNI == "" {
		fakeSNI = PickDefaultSNI()
	}
	decoy := c.buildDecoy(fakeSNI, b)
	if len(decoy) != len(b) {
		return c.fallbackSplit(dst, b, info, "could not build exact-length decoy ClientHello", false)
	}

	kind, lowTTL, ok := c.pickDrop(dst)
	if !ok {
		c.cache.RecordSplitBackoff(dst.RemoteAddr())
		return c.fallbackSplit(dst, b, info, "no usable decoy drop method", false)
	}

	if isFirst {
		c.activeKind.Store(int32(kind))
		c.activeTTL.Store(int32(lowTTL))
		if dsid, has := ExtractSessionID(decoy); has {
			rsid, _ := ExtractSessionID(b)
			if !bytes.Equal(dsid, rsid) {
				c.decoySID.Store(&dsid)
			}
		}
	}

	res := sendDecoySwap(dst, decoy, b, kind, lowTTL, c.logWarn, c.logInfo, isFirst, func(addr net.Addr, k, t int, why string) {
		c.reportReached(addr, k, t, why)
	}, func() bool {
		return c.closing.Load() || c.reported.Load()
	})

	if res.err == nil && !res.ttlTooHigh {
		c.logInfo(fmt.Sprintf("alfredsni: decoy sent via %s ttl=%d to %v (%dB)", dropKindName(kind), lowTTL, dst.RemoteAddr(), len(b)))
		return nil
	}

	// If nothing was queued on the socket, fall back cleanly on the same socket.
	if !res.queued {
		c.logWarn(fmt.Sprintf("alfredsni: decoy send failed before queuing (%s ttl=%d): %v", dropKindName(kind), lowTTL, res.err))
		c.cache.RecordDropFail(dst.RemoteAddr(), kind, lowTTL)
		return c.fallbackSplit(dst, b, info, fmt.Sprintf("decoy send error: %v", res.err), false)
	}

	// Decoy reached the server or swap errored after queuing: retry once with lower TTL before SNI-split.
	if res.ttlTooHigh {
		c.reportReached(dst.RemoteAddr(), kind, lowTTL, "early ACK before swap")
	} else {
		c.logWarn(fmt.Sprintf("alfredsni: decoy swap error after queuing (%s ttl=%d): %v", dropKindName(kind), lowTTL, res.err))
		c.cache.RecordDropFail(dst.RemoteAddr(), kind, lowTTL)
	}

	if isFirst && c.redial != nil && kind == dropKindTTL && lowTTL > 2 && c.cfg.Mode == ModeAuto {
		retryTTL := lowTTL - 2
		if retryTTL < 2 {
			retryTTL = 2
		}
		if fresh, err := c.redial(); err == nil {
			_ = dst.Close()
			c.mu.Lock()
			c.Conn = fresh
			c.mu.Unlock()
			c.activeTTL.Store(int32(retryTTL))
			c.reported.Store(false)
			c.logInfo(fmt.Sprintf("alfredsni: retrying decoy with lower ttl=%d on %v", retryTTL, fresh.RemoteAddr()))
			res2 := sendDecoySwap(fresh, decoy, b, dropKindTTL, retryTTL, c.logWarn, c.logInfo, true, func(addr net.Addr, k, t int, why string) {
				c.reportReached(addr, k, t, why)
			}, func() bool {
				return c.closing.Load() || c.reported.Load()
			})
			if res2.err == nil && !res2.ttlTooHigh {
				return nil
			}
			if res2.ttlTooHigh {
				c.reportReached(fresh.RemoteAddr(), dropKindTTL, retryTTL, "early ACK on retry")
			}
			return c.fallbackSplit(fresh, b, info, fmt.Sprintf("retry ttl=%d failed", retryTTL), res2.queued)
		}
	}

	if c.cfg.Strict && res.err != nil {
		return res.err
	}
	return c.fallbackSplit(dst, b, info, "decoy tainted after send", true)
}

func dropKindName(kind int) string {
	switch kind {
	case dropKindTTL:
		return "ttl"
	case dropKindIPOpt:
		return "ipopt"
	case dropKindMD5:
		return "md5"
	default:
		return "unknown"
	}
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
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	tcpStateEstablished = 1
	tcpStateCloseWait   = 8
	tcpStateClose       = 7

	queueWaitTimeout = time.Second
	settleMin        = 5 * time.Millisecond
	settleMax        = 60 * time.Millisecond
	watchAckWait     = 4 * time.Second
	watchVerdictWait = 3 * time.Second

	hopProbeTimeout = 2500 * time.Millisecond
	hopGraceWindow  = 20 * time.Millisecond
	hopMaxTTL       = 30
	hopFineFlows    = 2
)

var (
	pageFence     uint32
	memfdDisabled atomic.Bool
	ipOptNops     = []byte{1, 1, 1, 1}
	md5ProbeKey   = []byte("alfredsni")
	hopCoarseTTLs = []int{4, 6, 10, 16, 24}

	md5SupportOnce sync.Once
	md5SupportVal  bool
)

func md5Supported() bool {
	md5SupportOnce.Do(func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return
		}
		defer unix.Close(fd)
		md5SupportVal = setTCPMD5(fd, net.IPv4(127, 0, 0, 1), md5ProbeKey) == nil
	})
	return md5SupportVal
}

func dropSupported(kind int, isV6 bool) bool {
	switch kind {
	case dropKindTTL:
		return true
	case dropKindIPOpt:
		return !isV6
	case dropKindMD5:
		return md5Supported()
	default:
		return false
	}
}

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

func checkSocketIncompatible(dst net.Conn) (bool, string) {
	sc := unwrapSyscallConn(dst)
	if sc == nil {
		return true, "underlying conn does not expose syscall.Conn"
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return true, err.Error()
	}
	var tfo, proto int
	_ = rc.Control(func(fd uintptr) {
		tfo, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
		proto, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	})
	if tfo != 0 {
		return true, "incompatible with tcpFastOpen"
	}
	if proto == unix.IPPROTO_MPTCP {
		return true, "incompatible with tcpMptcp"
	}
	return false, ""
}

func readTCPInfo(rc syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = rc.Control(func(fd uintptr) {
		if ti, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			info = ti
		}
	})
	return info
}

func ttlOpt(isV6 bool) (level, opt int) {
	if isV6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func setTCPMD5(fd int, ip net.IP, key []byte) error {
	s := &unix.TCPMD5Sig{Keylen: uint16(len(key))}
	copy(s.Key[:], key)
	a := (*[128]byte)(unsafe.Pointer(&s.Addr))
	if v4 := ip.To4(); v4 != nil {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET
		copy(a[4:8], v4)
	} else {
		*(*uint16)(unsafe.Pointer(&a[0])) = unix.AF_INET6
		copy(a[8:24], ip.To16())
	}
	return unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG, s)
}

func applyDrop(fd int, kind int, ttl int, ip net.IP, isV6 bool) (func(int) error, error) {
	switch kind {
	case dropKindTTL:
		level, opt := ttlOpt(isV6)
		old, err := unix.GetsockoptInt(fd, level, opt)
		if err != nil || old <= 0 {
			old = 64
		}
		if err := unix.SetsockoptInt(fd, level, opt, clampTTL(ttl)); err != nil {
			return nil, err
		}
		return func(f int) error { return unix.SetsockoptInt(f, level, opt, old) }, nil
	case dropKindIPOpt:
		if err := unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptNops)); err != nil {
			return nil, err
		}
		return func(f int) error { return unix.SetsockoptString(f, unix.IPPROTO_IP, unix.IP_OPTIONS, "") }, nil
	case dropKindMD5:
		if err := setTCPMD5(fd, ip, md5ProbeKey); err != nil {
			return nil, err
		}
		return func(f int) error { return setTCPMD5(f, ip, nil) }, nil
	default:
		return nil, fmt.Errorf("alfredsni: unsupported drop kind %d", kind)
	}
}

type decoyBuf struct {
	mem   []byte
	memfd int
	file  *os.File
	pipe  [2]int
	mode  string
}

func (b *decoyBuf) close() {
	if b.mem != nil {
		_ = unix.Munmap(b.mem)
		b.mem = nil
	}
	if b.memfd >= 0 {
		_ = unix.Close(b.memfd)
		b.memfd = -1
	}
	if b.file != nil {
		_ = b.file.Close()
		b.file = nil
	}
	for i := range b.pipe {
		if b.pipe[i] >= 0 {
			_ = unix.Close(b.pipe[i])
			b.pipe[i] = -1
		}
	}
}

func newDecoyBuf(decoy []byte, logWarn func(string)) (*decoyBuf, error) {
	const rw = unix.PROT_READ | unix.PROT_WRITE
	n := len(decoy)

	// 1. Primary: memfd_create (RAM-only, works on Android without TMPDIR or filesystem).
	if !memfdDisabled.Load() {
		fd, err := unix.MemfdCreate("alfredsni-decoy", unix.MFD_CLOEXEC)
		if err == nil {
			b := &decoyBuf{memfd: fd, pipe: [2]int{-1, -1}, mode: "memfd+sendfile"}
			if err = unix.Ftruncate(fd, int64(n)); err == nil {
				if b.mem, err = unix.Mmap(fd, 0, n, rw, unix.MAP_SHARED); err == nil {
					copy(b.mem, decoy)
					return b, nil
				}
			}
			b.close()
			if logWarn != nil {
				logWarn(fmt.Sprintf("alfredsni: memfd setup failed (%v), trying vmsplice", err))
			}
		} else {
			if err == unix.ENOSYS || err == unix.EPERM || err == unix.EACCES {
				memfdDisabled.Store(true)
			}
			if logWarn != nil {
				logWarn(fmt.Sprintf("alfredsni: memfd_create failed (%v), trying vmsplice", err))
			}
		}
	}

	// 2. Fallback: anonymous MAP_SHARED page + pipe2 + vmsplice/splice (RAM-only, zero TMPDIR).
	mem, err := unix.Mmap(-1, 0, n, rw, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err == nil {
		b := &decoyBuf{mem: mem, memfd: -1, pipe: [2]int{-1, -1}, mode: "vmsplice+splice"}
		if err = unix.Pipe2(b.pipe[:], unix.O_CLOEXEC); err == nil {
			copy(b.mem, decoy)
			return b, nil
		}
		b.close()
		if logWarn != nil {
			logWarn(fmt.Sprintf("alfredsni: pipe2 failed (%v), trying temp file", err))
		}
	}

	// 3. Last-resort fallback: temp file under os.TempDir() (TMPDIR is set to cacheDir in CoreRuntime.kt).
	dir := os.TempDir()
	var ffd = -1
	var tmpFile *os.File
	if ofd, e := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600); e == nil && ofd >= 0 {
		ffd = ofd
	} else {
		f, e2 := os.CreateTemp(dir, ".asni-*")
		if e2 != nil {
			return nil, fmt.Errorf("alfredsni: all decoy buffer backends failed (tempdir=%s: %w)", dir, e2)
		}
		_ = os.Remove(f.Name())
		tmpFile = f
		ffd = int(f.Fd())
	}
	b := &decoyBuf{memfd: -1, file: tmpFile, pipe: [2]int{-1, -1}, mode: "tmpfile+sendfile"}
	if tmpFile == nil {
		b.memfd = ffd
	}
	for written := 0; written < n; {
		w, e := unix.Write(ffd, decoy[written:])
		if w > 0 {
			written += w
		}
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			b.close()
			return nil, fmt.Errorf("alfredsni: tmpfile write failed: %w", e)
		}
	}
	if b.mem, err = unix.Mmap(ffd, 0, n, rw, unix.MAP_SHARED); err != nil {
		b.close()
		return nil, fmt.Errorf("alfredsni: tmpfile mmap failed: %w", err)
	}
	return b, nil
}

func writeAllRaw(rc syscall.RawConn, step func(fd int) (bool, error)) error {
	var serr error
	err := rc.Write(func(fd uintptr) bool {
		for {
			done, e := step(int(fd))
			if e == unix.EINTR {
				continue
			}
			if e == unix.EAGAIN || e == unix.EWOULDBLOCK {
				return false
			}
			if e != nil || done {
				serr = e
				return true
			}
		}
	})
	if err != nil {
		return err
	}
	return serr
}

func (b *decoyBuf) send(rc syscall.RawConn) error {
	total := len(b.mem)
	if b.mode == "vmsplice+splice" {
		iov := []unix.Iovec{{Base: unsafe.SliceData(b.mem)}}
		iov[0].SetLen(total)
		q, err := unix.Vmsplice(b.pipe[1], iov, 0)
		if err != nil {
			return fmt.Errorf("vmsplice failed: %w", err)
		}
		if q != total {
			return fmt.Errorf("vmsplice short write: %d/%d", q, total)
		}
		rem := total
		return writeAllRaw(rc, func(fd int) (bool, error) {
			if rem <= 0 {
				return true, nil
			}
			n, e := unix.Splice(b.pipe[0], nil, fd, nil, rem, 0)
			if n > 0 {
				rem -= int(n)
			}
			if e == nil && n == 0 {
				return false, errors.New("splice returned 0")
			}
			return rem <= 0, e
		})
	}
	srcFD := b.memfd
	if b.file != nil {
		srcFD = int(b.file.Fd())
	}
	var off int64
	return writeAllRaw(rc, func(fd int) (bool, error) {
		if off >= int64(total) {
			return true, nil
		}
		n, e := unix.Sendfile(fd, srcFD, &off, total-int(off))
		if e == nil && n == 0 {
			return false, errors.New("sendfile returned 0")
		}
		return off >= int64(total), e
	})
}

func waitQueueEmpty(rc syscall.RawConn, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for {
		ti := readTCPInfo(rc)
		if ti == nil || ti.Notsent_bytes == 0 {
			return true
		}
		if ti.State == tcpStateClose {
			return false
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

func extractRemoteIP(addr net.Addr) net.IP {
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		return ta.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func sendDecoySwap(
	dst net.Conn,
	decoy, real []byte,
	kind int,
	lowTTL int,
	logWarn func(string),
	logInfo func(string),
	watch bool,
	onReached func(addr net.Addr, kind int, ttl int, reason string),
	shouldStop func() bool,
) sendResult {
	res := sendResult{kind: kind, ttlUsed: clampTTL(lowTTL)}
	if len(decoy) != len(real) || len(real) == 0 {
		res.err = errors.New("alfredsni: decoy and real lengths differ")
		return res
	}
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

	buf, err := newDecoyBuf(decoy, logWarn)
	if err != nil {
		res.err = err
		return res
	}
	defer buf.close()

	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	})

	// Ensure no prior bytes leave the socket with the decoy drop option applied.
	waitQueueEmpty(rc, 100*time.Millisecond)
	before := readTCPInfo(rc)
	settle := settleMin
	if before != nil && before.Rtt > 0 {
		paced := time.Duration(before.Rtt/2+before.Rttvar) * time.Microsecond
		if paced < settleMin {
			paced = settleMin
		}
		if paced > settleMax {
			paced = settleMax
		}
		settle = paced
	}

	isV6 := isNativeIPv6(dst.RemoteAddr())
	remoteIP := extractRemoteIP(dst.RemoteAddr())
	var undo func(int) error
	var optErr error
	if cerr := rc.Control(func(fd uintptr) {
		undo, optErr = applyDrop(int(fd), kind, res.ttlUsed, remoteIP, isV6)
	}); cerr != nil {
		res.err = cerr
		return res
	}
	if optErr != nil {
		res.err = fmt.Errorf("alfredsni: apply %s failed: %w", dropKindName(kind), optErr)
		return res
	}

	// From here on, decoy bytes may enter the wire.
	res.queued = true
	sendErr := buf.send(rc)
	if sendErr == nil {
		if !waitQueueEmpty(rc, queueWaitTimeout) {
			sendErr = fmt.Errorf("alfredsni: decoy still unsent after %v", queueWaitTimeout)
		} else {
			// Give the NIC/qdisc a short settle window while the low-TTL decoy leaves the device.
			// Never overwrite before Notsent_bytes == 0, and detect an early ACK immediately.
			waited := time.Duration(0)
			for waited < settle {
				step := time.Millisecond
				if settle-waited < step {
					step = settle - waited
				}
				time.Sleep(step)
				waited += step
				if ti := readTCPInfo(rc); ti != nil && before != nil && waited >= time.Millisecond {
					if ti.Bytes_acked-before.Bytes_acked >= uint64(len(real)) {
						res.ttlTooHigh = true
						break
					}
				}
			}
			// Swap the shared RAM page to the real ClientHello for kernel retransmission.
			copy(buf.mem, real)
			atomic.AddUint32(&pageFence, 1)
		}
	}

	var undoErr error
	if cerr := rc.Control(func(fd uintptr) {
		undoErr = undo(int(fd))
	}); cerr != nil {
		undoErr = cerr
	}
	if sendErr != nil {
		res.err = sendErr
		return res
	}
	if undoErr != nil {
		res.err = fmt.Errorf("alfredsni: restore %s failed: %w", dropKindName(kind), undoErr)
		return res
	}

	if watch && before != nil && !res.ttlTooHigh {
		addr := dst.RemoteAddr()
		go watchHandshake(rc, addr, before, len(real), kind, res.ttlUsed, onReached, logInfo, logWarn, shouldStop)
	}
	return res
}

func watchHandshake(
	rc syscall.RawConn,
	addr net.Addr,
	before *unix.TCPInfo,
	payloadLen int,
	kind int,
	ttlUsed int,
	onReached func(addr net.Addr, kind int, ttl int, reason string),
	logInfo func(string),
	logWarn func(string),
	shouldStop func() bool,
) {
	ackDeadline := time.Now().Add(watchAckWait)
	verdictDeadline := time.Now().Add(watchVerdictWait)
	wait := 2 * time.Millisecond
	checkedDrop := false
	for {
		if shouldStop != nil && shouldStop() {
			return
		}
		ti := readTCPInfo(rc)
		if ti == nil || ti.State == tcpStateClose {
			if ti != nil && ti.Bytes_received-before.Bytes_received <= 1 && !checkedDrop {
				defaultCache.RecordDropFail(addr, kind, ttlUsed)
				if logWarn != nil {
					logWarn(fmt.Sprintf("alfredsni: conn closed without server reply (%s ttl=%d) for %v", dropKindName(kind), ttlUsed, addr))
				}
			}
			return
		}
		if !checkedDrop && ti.Bytes_acked-before.Bytes_acked >= uint64(payloadLen) {
			checkedDrop = true
			if ti.Total_retrans == before.Total_retrans && ti.Bytes_retrans == before.Bytes_retrans {
				if onReached != nil {
					onReached(addr, kind, ttlUsed, "acked without retransmission")
				}
				return
			}
			if logInfo != nil {
				logInfo(fmt.Sprintf("alfredsni: decoy dropped cleanly (%s ttl=%d, retrans=%d) for %v", dropKindName(kind), ttlUsed, ti.Total_retrans-before.Total_retrans, addr))
			}
		}
		got := ti.Bytes_received - before.Bytes_received
		if got > 1 || (got == 1 && ti.State == tcpStateEstablished) {
			defaultCache.RecordSuccess(addr, true, kind, ttlUsed)
			return
		}
		if ti.State == tcpStateCloseWait || time.Now().After(verdictDeadline) {
			if !checkedDrop {
				defaultCache.RecordDropFail(addr, kind, ttlUsed)
				if logWarn != nil {
					logWarn(fmt.Sprintf("alfredsni: no server reply after decoy (%s ttl=%d) for %v", dropKindName(kind), ttlUsed, addr))
				}
			}
			return
		}
		if time.Now().After(ackDeadline) {
			return
		}
		time.Sleep(wait)
		wait *= 2
		if wait > 50*time.Millisecond {
			wait = 50 * time.Millisecond
		}
	}
}

type probeFD int

func (p probeFD) Control(f func(fd uintptr)) error { f(uintptr(p)); return nil }
func (p probeFD) Read(func(fd uintptr) bool) error { return errors.New("probe fd is not readable") }
func (p probeFD) Write(func(fd uintptr) bool) error { return errors.New("probe fd is not writable") }

func measureHop(dst net.Conn, controllers []Controller, logWarn func(string)) int {
	sc := unwrapSyscallConn(dst)
	ta, isTCP := dst.RemoteAddr().(*net.TCPAddr)
	if sc == nil || !isTCP || ta == nil {
		return 0
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return 0
	}
	isV6 := isNativeIPv6(ta)
	var (
		local    unix.Sockaddr
		mark     int
		dev      string
		info     *unix.TCPInfo
		localErr error
	)
	if cerr := rc.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		// Android unprivileged apps may get EPERM on SO_MARK; VpnService.protect runs via controllers.
		if m, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK); e == nil {
			mark = m
		}
		if d, e := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); e == nil {
			dev = d
		}
		local, localErr = unix.Getsockname(int(fd))
	}); cerr != nil || localErr != nil || local == nil {
		return 0
	}

	var (
		family  int
		network string
		to      unix.Sockaddr
	)
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		sa.Port = 0
		t := &unix.SockaddrInet4{Port: ta.Port}
		copy(t.Addr[:], ta.IP.To4())
		family, network, to = unix.AF_INET, "tcp4", t
	case *unix.SockaddrInet6:
		sa.Port = 0
		t := &unix.SockaddrInet6{Port: ta.Port}
		copy(t.Addr[:], ta.IP.To16())
		family, network, to = unix.AF_INET6, "tcp6", t
	default:
		return 0
	}

	wait := hopProbeTimeout
	if info != nil && info.Rtt > 0 {
		dyn := 2*time.Duration(info.Rtt)*time.Microsecond + 150*time.Millisecond
		if dyn < wait {
			wait = dyn
		}
	}

	runRound := func(ttls []int) int {
		fds := make([]int, 0, len(ttls))
		defer func() {
			for _, fd := range fds {
				_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
				_ = unix.Close(fd)
			}
		}()
		for _, ttl := range ttls {
			fd, e := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if e != nil {
				return 0
			}
			fds = append(fds, fd)
			remoteStr := ta.String()
			for _, ctl := range controllers {
				if ce := ctl(network, remoteStr, probeFD(fd)); ce != nil {
					if logWarn != nil {
						logWarn(fmt.Sprintf("alfredsni: hop probe controller failed: %v", ce))
					}
					return 0
				}
			}
			if mark != 0 {
				if got, ge := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK); ge != nil || got != mark {
					if se := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); se != nil && len(controllers) == 0 {
						// Without CAP_NET_ADMIN and without a protect controller, probes could loop back into TUN.
						return 0
					}
				}
			}
			if dev != "" {
				if de := unix.BindToDevice(fd, dev); de != nil && len(controllers) == 0 {
					return 0
				}
			}
			_ = unix.Bind(fd, local)
			level, opt := ttlOpt(isV6)
			if se := unix.SetsockoptInt(fd, level, opt, ttl); se != nil {
				return 0
			}
			if ce := unix.Connect(fd, to); ce != nil && ce != unix.EINPROGRESS {
				continue
			}
		}
		return pollHopFDs(fds, ttls, wait)
	}

	hop := runRound(hopCoarseTTLs)
	below := 0
	if hop == 0 {
		hop = runRound([]int{hopMaxTTL})
		below = hopCoarseTTLs[len(hopCoarseTTLs)-1]
	}
	if hop == 0 {
		return 0
	}
	for _, t := range hopCoarseTTLs {
		if t < hop {
			below = t
		}
	}
	var fine []int
	start := below + 1
	if start < 2 {
		start = 2
	}
	for t := start; t < hop; t++ {
		for k := 0; k < hopFineFlows; k++ {
			fine = append(fine, t)
		}
	}
	if len(fine) > 0 {
		if lower := runRound(fine); lower > 0 && lower < hop {
			hop = lower
		}
	}
	return hop
}

func pollHopFDs(fds, ttls []int, wait time.Duration) int {
	polls := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		polls[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLOUT}
	}
	hop := 0
	start := time.Now()
	deadline := start.Add(wait)
	for {
		pending := false
		for i, p := range polls {
			if p.Fd >= 0 && (hop == 0 || ttls[i] < hop) {
				pending = true
			}
		}
		left := time.Until(deadline)
		if left <= 0 || !pending {
			return hop
		}
		if _, err := unix.Poll(polls, int(left.Milliseconds())+1); err != nil && err != unix.EINTR {
			return hop
		}
		for i := range polls {
			p := &polls[i]
			if p.Fd < 0 || p.Revents == 0 {
				continue
			}
			if e, err := unix.GetsockoptInt(int(p.Fd), unix.SOL_SOCKET, unix.SO_ERROR); err == nil && e == 0 {
				if hop == 0 || ttls[i] < hop {
					if hop == 0 {
						grace := time.Since(start) / 4
						if grace < hopGraceWindow {
							grace = hopGraceWindow
						}
						if time.Until(deadline) > grace {
							deadline = time.Now().Add(grace)
						}
					}
					hop = ttls[i]
				}
			}
			p.Fd = -1
		}
	}
}
'''

CONN_OTHER_GO = r'''//go:build !linux

package alfredsni

import (
	"errors"
	"net"
)

func dropSupported(_ int, _ bool) bool { return false }
func isNativeIPv6(_ net.Addr) bool    { return false }
func checkSocketIncompatible(_ net.Conn) (bool, string) {
	return true, "alfredsni: decoy page-swap requires linux/android"
}
func measureHop(_ net.Conn, _ []Controller, _ func(string)) int { return 0 }

func sendDecoySwap(
	_ net.Conn,
	_, _ []byte,
	kind int,
	lowTTL int,
	_ func(string),
	_ func(string),
	_ bool,
	_ func(addr net.Addr, kind int, ttl int, reason string),
	_ func() bool,
) sendResult {
	return sendResult{
		kind:    kind,
		ttlUsed: clampTTL(lowTTL),
		err:     errors.New("alfredsni: decoy page-swap requires linux/android"),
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
				Mode:      alfredsni.ModeMirage,
				TTL:       n,
				AutoTTL:   false,
				ForceDrop: 0,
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
		ForceDrop:  -1,
		SplitDelay: alfredsni.DefaultSplitDelay,
	}
	if rest == "" {
		return cfg
	}
	parts := strings.Split(rest, ".")
	i := 0
	seenAuto := false
	for i < len(parts) {
		tok := strings.ToLower(strings.TrimSpace(parts[i]))
		switch {
		case tok == "strict":
			cfg.Strict = true
			i++
		case tok == "hello" || tok == "swap" || tok == "embed" || tok == "clienthello" || tok == "fullhello":
			// Compatible with Decoy222 method words; AlfredSni always runs full exact-length TLS ClientHello swap.
			i++
		case tok == "auto":
			seenAuto = true
			cfg.AutoTTL = true
			cfg.Mode = alfredsni.ModeAuto
			cfg.ForceDrop = -1
			i++
		case tok == "ipopt":
			cfg.Mode = alfredsni.ModeMirage
			cfg.ForceDrop = 1
			cfg.AutoTTL = false
			i++
		case tok == "md5":
			cfg.Mode = alfredsni.ModeMirage
			cfg.ForceDrop = 2
			cfg.AutoTTL = false
			i++
		case tok == "ttl" && i+1 < len(parts):
			if n, err := strconv.Atoi(parts[i+1]); err == nil && n >= 1 && n <= 32 {
				cfg.TTL = n
				cfg.ForceDrop = 0
				if !seenAuto {
					cfg.AutoTTL = false
					cfg.Mode = alfredsni.ModeMirage
				}
				i += 2
				continue
			}
			i++
		default:
			if n, err := strconv.Atoi(tok); err == nil && n >= 1 && n <= 32 && cfg.FakeSNI == "" && !seenAuto {
				cfg.TTL = n
				cfg.ForceDrop = 0
				cfg.AutoTTL = false
				cfg.Mode = alfredsni.ModeMirage
				i++
				continue
			}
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

func snapshotDialerControllers() []alfredsni.Controller {
	ControllersLock.Lock()
	defer ControllersLock.Unlock()
	if len(Controllers) == 0 {
		return nil
	}
	out := make([]alfredsni.Controller, len(Controllers))
	copy(out, Controllers)
	return out
}

func wrapDialModeConn(logCtx context.Context, conn net.Conn, opts *dialModeOptions, redialPlain func() (net.Conn, error)) net.Conn {
	if opts == nil {
		return conn
	}
	if opts.alfred != nil {
		if opts.alfred.Mode == alfredsni.ModeDirect {
			return conn
		}
		cfg := *opts.alfred
		cfg.Controllers = snapshotDialerControllers()
		cfg.LogInfo = func(msg string) { errors.LogInfo(logCtx, msg) }
		cfg.LogWarn = func(msg string) { errors.LogWarning(logCtx, msg) }
		return alfredsni.NewConn(conn, cfg, redialPlain)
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
			return wrapDialModeConn(baseCtx, fbConn, fbOpts, redialPlain), nil
		}
		return newFallbackConn(baseCtx, conn, dialOpts.fallbackWait, redialFallback), nil
	}
	return wrapDialModeConn(baseCtx, conn, dialOpts, redialPlain), nil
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
