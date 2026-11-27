package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCA(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrivateCAIsTrusted(t *testing.T) {
	t.Setenv("NATS_CA_FILE", writeCA(t))
	cfg, err := withCA(nil, "NATS_CA_FILE")
	if err != nil || cfg == nil || cfg.RootCAs == nil {
		t.Fatalf("expected a config trusting the CA, got %v %v", cfg, err)
	}
}

func TestNoCAMeansSystemRoots(t *testing.T) {
	t.Setenv("REDIS_CA_FILE", "")
	if cfg, err := withCA(nil, "REDIS_CA_FILE"); cfg != nil || err != nil {
		t.Fatalf("expected nil (system roots), got %v %v", cfg, err)
	}
}

func TestBadCAFileIsAnError(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(bad, []byte("not a certificate"), 0o600)
	t.Setenv("NATS_CA_FILE", bad)
	if _, err := withCA(nil, "NATS_CA_FILE"); err == nil {
		t.Fatal("a file without certificates must be refused")
	}
}
