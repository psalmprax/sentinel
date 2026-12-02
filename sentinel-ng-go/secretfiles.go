package main

import (
	"fmt"
	"os"
	"strings"
)

// secretSettings may be supplied as NAME_FILE=/path (Vault Agent, Secrets Store CSI, Kubernetes secrets);
// the file's content, trailing newline stripped, becomes NAME. Setting both is refused.
var secretSettings = []string{"DATABASE_URL", "REDIS_URL", "NATS_URL", "NATS_PASSWORD", "EDGE_API_KEYS", "SENTINEL_API_KEY", "CORE_API_KEY"}

func loadSecretFiles() error {
	for _, name := range secretSettings {
		path := strings.TrimSpace(os.Getenv(name + "_FILE"))
		if path == "" {
			continue
		}
		if os.Getenv(name) != "" {
			return fmt.Errorf("%s and %s_FILE are both set; set one", name, name)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("%s_FILE: cannot read %s: %w", name, path, err)
		}
		value := strings.TrimRight(string(raw), "\r\n")
		if value == "" {
			return fmt.Errorf("%s_FILE: %s is empty", name, path)
		}
		if err := os.Setenv(name, value); err != nil {
			return err
		}
	}
	return nil
}
