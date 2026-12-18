// Package config loads and validates the CyclOps runtime configuration.
//
// Configuration is sourced from an optional config file (YAML/JSON/TOML, any
// format viper understands) layered under environment variables prefixed with
// CYCLOPS_. Environment variables always win over file values. All validation
// errors are collected and returned together so an operator can fix a bad
// deployment in a single pass.
//
// Secrets (JWT signing key, SIEM password, OpenAEV API key, initial admin
// password) are read from the environment here. In production these should be
// injected from the configured SecretBackend (Vault / AWS Secrets Manager);
// the backend selection is validated but the fetch itself is wired at a higher
// layer. No secret value is ever logged.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// SecretBackend selects where runtime secrets are ultimately sourced from.
type SecretBackend string

// Supported secret backends.
const (
	SecretBackendEnv   SecretBackend = "env"
	SecretBackendVault SecretBackend = "vault"
	SecretBackendAWSMS SecretBackend = "aws_sm"
)

// Default values applied when a field is left unset.
const (
	defaultPort                 = 8080
	defaultSessionTTLHours      = 24
	defaultDBPoolSize           = 10
	defaultOpenAEVTimeoutSecs   = 30
	defaultOpenAEVMaxRetries    = 3
	defaultSIEMTimeoutSecs      = 30
	defaultSIEMRateLimitRPS     = 5.0
	defaultMaxEventsPerCampaign = 1000
)

// Config is the fully-resolved CyclOps configuration.
type Config struct {
	DB      DBConfig
	OpenAEV OpenAEVConfig
	SIEM    SIEMConfig
	LLM     LLMConfig
	Scope   ScopeConfig
	Auth    AuthConfig
	Server  ServerConfig
	Secrets SecretBackend
}

// ServerConfig controls the HTTP server and session handling.
type ServerConfig struct {
	Port            int
	JWTSecret       string // secret — never logged
	SessionTTLHours int
}

// AuthConfig holds first-run bootstrap credentials for the initial admin user.
// InitialAdminPassword is consumed only on first run (when no users exist) and
// is never persisted in plain text.
type AuthConfig struct {
	InitialAdminUser     string
	InitialAdminPassword string // secret — never logged
}

// DBConfig holds the PostgreSQL connection settings.
type DBConfig struct {
	URL      string // may embed a password — never logged
	PoolSize int
}

// OpenAEVConfig holds connectivity settings for the OpenAEV ThreatOps platform
// that executes the pre-approved simulation injects.
type OpenAEVConfig struct {
	BaseURL        string
	APIKey         string // secret — never logged
	TimeoutSeconds int
	MaxRetries     int
}

// LLMConfig configures the autonomous-mission planner. With no APIKey the
// deterministic heuristic planner is used instead (no network, no LLM).
type LLMConfig struct {
	APIKey  string // secret — never logged
	Model   string
	BaseURL string
}

// SIEMConfig holds connectivity settings for the FortiSIEM REST API used to
// observe whether expected detection events fired.
type SIEMConfig struct {
	BaseURL        string
	Username       string
	Password       string // secret — never logged
	TimeoutSeconds int
	RateLimitRPS   float64
	// TLSPinSHA256 pins the server's leaf certificate (hex SHA-256, colons
	// optional). Use it when the server does not send its intermediate CA and the
	// root is not in the system store. The handshake still has to present that
	// exact certificate; verification is replaced by the pin, never skipped.
	TLSPinSHA256 string
	// CAFile adds extra trusted CA certificates (PEM) to the system pool.
	CAFile string
}

// ScopeConfig constrains every action to the pre-approved canary fleet. An
// empty CanaryHosts list is rejected: CyclOps must never be able to target a
// host that was not explicitly authorized.
type ScopeConfig struct {
	CanaryHosts          []string
	CanaryUsers          []string
	MaxEventsPerCampaign int
}

// Load reads configuration from the optional file at configPath (pass "" to
// skip the file and use environment variables only) and returns a validated
// Config. When validation fails, every problem is reported in a single joined
// error rather than only the first one encountered.
func Load(configPath string) (*Config, error) {
	v := viper.New()

	v.SetDefault("server.port", defaultPort)
	v.SetDefault("server.session_ttl_hours", defaultSessionTTLHours)
	v.SetDefault("db.pool_size", defaultDBPoolSize)
	v.SetDefault("openaev.timeout_seconds", defaultOpenAEVTimeoutSecs)
	v.SetDefault("openaev.max_retries", defaultOpenAEVMaxRetries)
	v.SetDefault("siem.timeout_seconds", defaultSIEMTimeoutSecs)
	v.SetDefault("siem.rate_limit_rps", defaultSIEMRateLimitRPS)
	v.SetDefault("scope.max_events_per_campaign", defaultMaxEventsPerCampaign)
	v.SetDefault("secret_backend", string(SecretBackendEnv))

	if configPath != "" {
		v.SetConfigFile(configPath)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("config.Load: reading %q: %w", configPath, err)
		}
	}

	// Explicit env bindings. The CYCLOPS_ names are deliberately mapped by hand
	// because they do not follow a single mechanical rule (e.g. FORTISIEM_* maps
	// onto the SIEM struct).
	v.SetEnvPrefix("CYCLOPS")
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	for key, env := range map[string]string{
		"db.url":                        "CYCLOPS_DB_URL",
		"db.pool_size":                  "CYCLOPS_DB_POOL_SIZE",
		"openaev.base_url":              "CYCLOPS_OPENAEV_BASE_URL",
		"openaev.api_key":               "CYCLOPS_OPENAEV_API_KEY",
		"openaev.timeout_seconds":       "CYCLOPS_OPENAEV_TIMEOUT_SECONDS",
		"openaev.max_retries":           "CYCLOPS_OPENAEV_MAX_RETRIES",
		"siem.base_url":                 "CYCLOPS_FORTISIEM_BASE_URL",
		"siem.username":                 "CYCLOPS_FORTISIEM_USERNAME",
		"siem.password":                 "CYCLOPS_FORTISIEM_PASSWORD",
		"siem.timeout_seconds":          "CYCLOPS_FORTISIEM_TIMEOUT_SECONDS",
		"siem.rate_limit_rps":           "CYCLOPS_FORTISIEM_RATE_LIMIT_RPS",
		"siem.tls_pin_sha256":           "CYCLOPS_FORTISIEM_TLS_PIN_SHA256",
		"siem.ca_file":                  "CYCLOPS_FORTISIEM_CA_FILE",
		"llm.api_key":                   "CYCLOPS_LLM_API_KEY",
		"llm.model":                     "CYCLOPS_LLM_MODEL",
		"llm.base_url":                  "CYCLOPS_LLM_BASE_URL",
		"scope.canary_hosts":            "CYCLOPS_CANARY_HOSTS",
		"scope.canary_users":            "CYCLOPS_CANARY_USERS",
		"scope.max_events_per_campaign": "CYCLOPS_MAX_EVENTS_PER_CAMPAIGN",
		"secret_backend":                "CYCLOPS_SECRET_BACKEND",
		"server.port":                   "CYCLOPS_SERVER_PORT",
		"server.jwt_secret":             "CYCLOPS_SERVER_JWT_SECRET",
		"server.session_ttl_hours":      "CYCLOPS_SERVER_SESSION_TTL_HOURS",
		"auth.initial_admin_user":       "CYCLOPS_AUTH_INITIAL_ADMIN_USER",
		"auth.initial_admin_password":   "CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD",
	} {
		_ = v.BindEnv(key, env)
	}

	cfg := &Config{
		DB: DBConfig{
			URL:      v.GetString("db.url"),
			PoolSize: v.GetInt("db.pool_size"),
		},
		OpenAEV: OpenAEVConfig{
			BaseURL:        v.GetString("openaev.base_url"),
			APIKey:         v.GetString("openaev.api_key"),
			TimeoutSeconds: v.GetInt("openaev.timeout_seconds"),
			MaxRetries:     v.GetInt("openaev.max_retries"),
		},
		SIEM: SIEMConfig{
			BaseURL:        v.GetString("siem.base_url"),
			Username:       v.GetString("siem.username"),
			Password:       v.GetString("siem.password"),
			TimeoutSeconds: v.GetInt("siem.timeout_seconds"),
			RateLimitRPS:   v.GetFloat64("siem.rate_limit_rps"),
			TLSPinSHA256:   strings.TrimSpace(v.GetString("siem.tls_pin_sha256")),
			CAFile:         strings.TrimSpace(v.GetString("siem.ca_file")),
		},
		LLM: LLMConfig{
			APIKey:  strings.TrimSpace(v.GetString("llm.api_key")),
			Model:   strings.TrimSpace(v.GetString("llm.model")),
			BaseURL: strings.TrimSpace(v.GetString("llm.base_url")),
		},
		Scope: ScopeConfig{
			CanaryHosts:          csvSlice(v, "scope.canary_hosts"),
			CanaryUsers:          csvSlice(v, "scope.canary_users"),
			MaxEventsPerCampaign: v.GetInt("scope.max_events_per_campaign"),
		},
		Auth: AuthConfig{
			InitialAdminUser:     v.GetString("auth.initial_admin_user"),
			InitialAdminPassword: v.GetString("auth.initial_admin_password"),
		},
		Server: ServerConfig{
			Port:            v.GetInt("server.port"),
			JWTSecret:       v.GetString("server.jwt_secret"),
			SessionTTLHours: v.GetInt("server.session_ttl_hours"),
		},
		Secrets: SecretBackend(strings.TrimSpace(v.GetString("secret_backend"))),
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// MustLoad behaves like Load but panics on error. Intended for program startup
// where a misconfiguration must be fatal.
func MustLoad(configPath string) *Config {
	c, err := Load(configPath)
	if err != nil {
		panic(fmt.Sprintf("config.MustLoad: %v", err))
	}
	return c
}

// validate collects every configuration problem and returns them joined, so a
// single call surfaces all errors at once.
func (c *Config) validate() error {
	var errs []error

	required := func(val, name string) {
		if strings.TrimSpace(val) == "" {
			errs = append(errs, fmt.Errorf("config: %s is required", name))
		}
	}
	required(c.DB.URL, "db.url (CYCLOPS_DB_URL)")
	required(c.OpenAEV.BaseURL, "openaev.base_url (CYCLOPS_OPENAEV_BASE_URL)")
	required(c.SIEM.BaseURL, "siem.base_url (CYCLOPS_FORTISIEM_BASE_URL)")
	required(c.Server.JWTSecret, "server.jwt_secret (CYCLOPS_SERVER_JWT_SECRET)")

	if pin := strings.ReplaceAll(c.SIEM.TLSPinSHA256, ":", ""); pin != "" {
		if b, err := hex.DecodeString(pin); err != nil || len(b) != sha256.Size {
			errs = append(errs, errors.New("config: siem.tls_pin_sha256 must be a SHA-256 fingerprint (64 hex characters, colons optional)"))
		}
	}
	if len(c.Scope.CanaryHosts) == 0 {
		errs = append(errs, errors.New("config: scope.canary_hosts (CYCLOPS_CANARY_HOSTS) must list at least one authorized host"))
	}

	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Errorf("config: server.port %d is out of range", c.Server.Port))
	}
	if c.DB.PoolSize <= 0 {
		errs = append(errs, fmt.Errorf("config: db.pool_size %d must be positive", c.DB.PoolSize))
	}

	switch c.Secrets {
	case SecretBackendEnv, SecretBackendVault, SecretBackendAWSMS:
		// ok
	default:
		errs = append(errs, fmt.Errorf("config: unknown secret_backend %q (want env|vault|aws_sm)", c.Secrets))
	}

	return errors.Join(errs...)
}

// csvSlice reads a string-slice value that may arrive either as a native list
// (from a config file) or as a single comma-separated string (from an env
// var). Blank entries are dropped and surrounding whitespace trimmed.
//
// It intentionally avoids viper.GetStringSlice, which splits env-var strings on
// whitespace and so would corrupt comma-separated, space-padded input such as
// "a , b". The raw value is inspected instead and split on commas only.
func csvSlice(v *viper.Viper, key string) []string {
	var parts []string
	switch val := v.Get(key).(type) {
	case nil:
		return nil
	case string:
		parts = strings.Split(val, ",")
	case []string:
		parts = val
	case []any:
		for _, e := range val {
			parts = append(parts, fmt.Sprint(e))
		}
	default:
		parts = strings.Split(fmt.Sprint(val), ",")
	}
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
