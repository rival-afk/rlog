package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type Config struct {
	Endpoint        string    `json:"endpoint"`
	AuthEndpoint    string    `json:"auth_endpoint"`
	Project         string    `json:"project"`
	AutoUpdate      bool      `json:"auto_update"`
	LastUpdateCheck time.Time `json:"last_update_check"`
}

type AuthState struct {
	Token       string `json:"token"`
	KID         string `json:"kid,omitempty"`
	UN          string `json:"un,omitempty"`
	Role        string `json:"role,omitempty"`
	Exp         int64  `json:"exp,omitempty"`
	DeviceToken string `json:"device_token,omitempty"`
}

func homeDir() string {
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

func configDir() string {
	if v := os.Getenv("RLOG_HOME"); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".config", "rlog")
}

func configPath() string    { return filepath.Join(configDir(), "config.json") }
func authPath() string      { return filepath.Join(configDir(), "auth.json") }
func deviceTokenPath() string { return filepath.Join(configDir(), "device_token") }

func defaultConfig() Config {
	return Config{
		Endpoint:     "https://log.rival-afk.com",
		AuthEndpoint: "https://auth.rival-afk.com",
		AutoUpdate:   true,
	}
}

func loadConfig() Config {
	c := defaultConfig()
	b, err := os.ReadFile(configPath())
	if err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if c.Endpoint == "" {
		c.Endpoint = defaultConfig().Endpoint
	}
	if c.AuthEndpoint == "" {
		c.AuthEndpoint = defaultConfig().AuthEndpoint
	}
	if v := os.Getenv("RLOG_ENDPOINT"); v != "" {
		c.Endpoint = trimSlash(v)
	}
	if v := os.Getenv("RLOG_AUTH_ENDPOINT"); v != "" {
		c.AuthEndpoint = trimSlash(v)
	}
	if v := os.Getenv("RLOG_PROJECT"); v != "" {
		c.Project = v
	}
	if os.Getenv("RLOG_NO_UPDATE") == "1" {
		c.AutoUpdate = false
	}
	return c
}

func saveConfig(c Config) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath(), append(b, '\n'), 0o600)
}

func loadAuth() AuthState {
	var a AuthState
	b, err := os.ReadFile(authPath())
	if err == nil {
		_ = json.Unmarshal(b, &a)
	}
	if v := os.Getenv("RLOG_TOKEN"); v != "" {
		a.Token = v
	}
	return a
}

func saveAuth(a AuthState) error {
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(authPath(), append(b, '\n'), 0o600)
}

func tokenValid(a AuthState) bool {
	if a.Token == "" {
		return false
	}
	return a.Exp == 0 || time.Now().Unix()+30 < a.Exp
}

func trimSlash(s string) string {
	for len(s) > 1 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
