package main

import "testing"

func TestSubnetKey(t *testing.T) {
	cases := map[string]string{
		"192.168.10.77":           "192.168.10.0/24",
		"192.168.10.1":            "192.168.10.0/24",
		"2001:db8:abcd:12::1":     "2001:db8:abcd:12::/64",
		"2001:db8:abcd:12:ffff::": "2001:db8:abcd:12::/64",
		"not-an-ip":               "",
	}
	for in, want := range cases {
		if got := SubnetKey(in); got != want {
			t.Errorf("SubnetKey(%q) = %q, want %q", in, got, want)
		}
	}
	// Regression: every IPv6 client used to collapse into one "<nil>" bucket.
	if SubnetKey("2001:db8:1::1") == SubnetKey("2001:db8:2::1") {
		t.Fatal("distinct IPv6 /64s must not share a bucket")
	}
}

func TestSecureEqual(t *testing.T) {
	if !SecureEqual("abc", "abc") || SecureEqual("abc", "abd") || SecureEqual("", "") {
		t.Fatal("SecureEqual misbehaves")
	}
}
