package main

// Small, dependency-free helpers (unit-tested in netutil_test.go).

import (
	"crypto/subtle"
	"net"
)

// SubnetKey groups an address into the block BotShield rate-limits:
// /24 for IPv4 and /64 for IPv6. Returns "" for unparsable input.
func SubnetKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// SecureEqual compares secrets in constant time.
func SecureEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// anyKeyMatches compares the presented key with every accepted key in constant time (it does not stop at the
// first match, so timing does not reveal which key, or how many, exist).
func anyKeyMatches(presented string, keys []string) bool {
	matched := false
	for _, k := range keys {
		if SecureEqual(presented, k) {
			matched = true
		}
	}
	return matched
}
