package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

type Login struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user"`
	KeyFile     string `json:"key_file"`
	HostKey     string `json:"host_key"`
}

type Config struct {
	Listen        string  `json:"listen"`
	Secret        string  `json:"secret"`
	MaxConcurrent int     `json:"max_concurrent,omitempty"`
	Logins        []Login `json:"logins"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.MaxConcurrent < 0 {
		return nil, fmt.Errorf("config: max_concurrent must not be negative")
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 10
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
		if l.Port < 1 || l.Port > 65535 {
			return nil, fmt.Errorf("config: login %q has invalid port %d", l.Name, l.Port)
		}
		keyBytes, err := os.ReadFile(l.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("config: login %q: %w", l.Name, err)
		}
		if _, err := ssh.ParsePrivateKey(keyBytes); err != nil {
			return nil, fmt.Errorf("config: login %q: invalid key_file: %w", l.Name, err)
		}
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l.HostKey)); err != nil {
			return nil, fmt.Errorf("config: login %q: invalid host_key: %w", l.Name, err)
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
