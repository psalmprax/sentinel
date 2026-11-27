package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

// caPool loads the PEM bundle named by env (NATS_CA_FILE, REDIS_CA_FILE), for servers whose certificates
// come from a private CA (the cluster's own nats-tls and redis-tls Secrets). nil when env is unset: the
// system roots are used.
func caPool(env string) (*x509.CertPool, error) {
	path := strings.TrimSpace(os.Getenv(env))
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", env, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificates in %s", env, path)
	}
	return pool, nil
}

// withCA returns cfg (or a new TLS 1.2+ config) trusting the CA in env, when set.
func withCA(cfg *tls.Config, env string) (*tls.Config, error) {
	pool, err := caPool(env)
	if err != nil || pool == nil {
		return cfg, err
	}
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.RootCAs = pool
	return cfg, nil
}
