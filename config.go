package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// Login is one SSH endpoint the AI may use. Credentials never leave the server.
type Login struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user"`
	KeyFile     string `json:"key_file"`
	HostKey     string `json:"host_key"` // authorized_keys format, e.g. "ssh-ed25519 AAAA..."
}

// Config is the single config file holding everything.
type Config struct {
	Listen string  `json:"listen"`
	Secret string  `json:"secret"`
	Logins []Login `json:"logins"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.Secret == "" {
		return nil, fmt.Errorf("config: secret must not be empty")
	}
	if len(c.Logins) == 0 {
		return nil, fmt.Errorf("config: at least one login is required")
	}
	seen := map[string]bool{}
	for i := range c.Logins {
		l := &c.Logins[i]
		if l.Port == 0 {
			l.Port = 22
		}
		switch {
		case l.Name == "":
			return nil, fmt.Errorf("config: login %d has no name", i)
		case seen[l.Name]:
			return nil, fmt.Errorf("config: duplicate login %q", l.Name)
		case l.Host == "", l.User == "", l.KeyFile == "", l.HostKey == "":
			return nil, fmt.Errorf("config: login %q needs host, user, key_file and host_key", l.Name)
		}
		seen[l.Name] = true
	}
	return &c, nil
}

func (c *Config) login(name string) (*Login, bool) {
	for i := range c.Logins {
		if c.Logins[i].Name == name {
			return &c.Logins[i], true
		}
	}
	return nil, false
}
