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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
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
	Port      int
	JWTSecret string // secret — never logged
	// JWTSecretPrevious is the retired signing secret kept only to validate
	// sessions issued before a rotation. New tokens always use JWTSecret.
	JWTSecretPrevious string // secret — never logged
	SessionTTLHours   int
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

// LLMProfile is one provider in the planner failover chain. Prices are
// optional and configurable per profile; 0 means calls are counted in tokens
// only (CostUSD stays 0 and no cost cap is enforced).
type LLMProfile struct {
	Name                    string  `json:"name" mapstructure:"name"`
	BaseURL                 string  `json:"base_url" mapstructure:"base_url"`
	APIKey                  string  `json:"api_key" mapstructure:"api_key"`           // secret — never logged
	APIKeyFile              string  `json:"api_key_file" mapstructure:"api_key_file"` // path to a secret file
	Model                   string  `json:"model" mapstructure:"model"`
	TimeoutSeconds          int     `json:"timeout_seconds" mapstructure:"timeout_seconds"`
	InputCostPerMillionUSD  float64 `json:"input_cost_per_million_usd" mapstructure:"input_cost_per_million_usd"`
	OutputCostPerMillionUSD float64 `json:"output_cost_per_million_usd" mapstructure:"output_cost_per_million_usd"`
}

// LLMConfig configures the autonomous-mission planner. With no profiles and
// no APIKey the deterministic heuristic planner is used instead (no network,
// no LLM). Profiles are tried in order; the first success wins.
type LLMConfig struct {
	APIKey          string // legacy single-profile secret — never logged
	Model           string
	BaseURL         string
	Profiles        []LLMProfile
	DailyTokenQuota int // in+out tokens per UTC day across all missions; 0 disables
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
		"llm.profiles":                  "CYCLOPS_LLM_PROFILES",
		"llm.daily_token_quota":         "CYCLOPS_LLM_DAILY_TOKEN_QUOTA",
		"scope.canary_hosts":            "CYCLOPS_CANARY_HOSTS",
		"scope.canary_users":            "CYCLOPS_CANARY_USERS",
		"scope.max_events_per_campaign": "CYCLOPS_MAX_EVENTS_PER_CAMPAIGN",
		"secret_backend":                "CYCLOPS_SECRET_BACKEND",
		"server.port":                   "CYCLOPS_SERVER_PORT",
		"server.jwt_secret":             "CYCLOPS_SERVER_JWT_SECRET",
		"server.jwt_secret_previous":    "CYCLOPS_SERVER_JWT_SECRET_PREVIOUS",
		"server.session_ttl_hours":      "CYCLOPS_SERVER_SESSION_TTL_HOURS",
		"auth.initial_admin_user":       "CYCLOPS_AUTH_INITIAL_ADMIN_USER",
		"auth.initial_admin_password":   "CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD",
	} {
		_ = v.BindEnv(key, env)
	}

	var loadErrs []error
	secret := func(key, env string) string {
		if p := strings.TrimSpace(os.Getenv(env + "_FILE")); p != "" {
			b, err := os.ReadFile(p)
			if err != nil {
				loadErrs = append(loadErrs, fmt.Errorf("config: %s_FILE: %w", env, err))
				return ""
			}
			val := strings.TrimSpace(string(b))
			if val == "" {
				loadErrs = append(loadErrs, fmt.Errorf("config: %s_FILE is empty", env))
			}
			return val
		}
		return strings.TrimSpace(v.GetString(key))
	}
	profiles, profErr := parseLLMProfiles(v, configDir(configPath))
	if profErr != nil {
		loadErrs = append(loadErrs, profErr)
	}
	cfg := &Config{
		DB: DBConfig{
			URL:      secret("db.url", "CYCLOPS_DB_URL"),
			PoolSize: v.GetInt("db.pool_size"),
		},
		OpenAEV: OpenAEVConfig{
			BaseURL:        v.GetString("openaev.base_url"),
			APIKey:         secret("openaev.api_key", "CYCLOPS_OPENAEV_API_KEY"),
			TimeoutSeconds: v.GetInt("openaev.timeout_seconds"),
			MaxRetries:     v.GetInt("openaev.max_retries"),
		},
		SIEM: SIEMConfig{
			BaseURL:        v.GetString("siem.base_url"),
			Username:       v.GetString("siem.username"),
			Password:       secret("siem.password", "CYCLOPS_FORTISIEM_PASSWORD"),
			TimeoutSeconds: v.GetInt("siem.timeout_seconds"),
			RateLimitRPS:   v.GetFloat64("siem.rate_limit_rps"),
			TLSPinSHA256:   strings.TrimSpace(v.GetString("siem.tls_pin_sha256")),
			CAFile:         strings.TrimSpace(v.GetString("siem.ca_file")),
		},
		LLM: LLMConfig{
			APIKey:          secret("llm.api_key", "CYCLOPS_LLM_API_KEY"),
			Model:           strings.TrimSpace(v.GetString("llm.model")),
			BaseURL:         strings.TrimSpace(v.GetString("llm.base_url")),
			Profiles:        profiles,
			DailyTokenQuota: v.GetInt("llm.daily_token_quota"),
		},
		Scope: ScopeConfig{
			CanaryHosts:          csvSlice(v, "scope.canary_hosts"),
			CanaryUsers:          csvSlice(v, "scope.canary_users"),
			MaxEventsPerCampaign: v.GetInt("scope.max_events_per_campaign"),
		},
		Auth: AuthConfig{
			InitialAdminUser:     v.GetString("auth.initial_admin_user"),
			InitialAdminPassword: secret("auth.initial_admin_password", "CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD"),
		},
		Server: ServerConfig{
			Port:              v.GetInt("server.port"),
			JWTSecret:         secret("server.jwt_secret", "CYCLOPS_SERVER_JWT_SECRET"),
			JWTSecretPrevious: secret("server.jwt_secret_previous", "CYCLOPS_SERVER_JWT_SECRET_PREVIOUS"),
			SessionTTLHours:   v.GetInt("server.session_ttl_hours"),
		},
		Secrets: SecretBackend(strings.TrimSpace(v.GetString("secret_backend"))),
	}
	if len(cfg.LLM.Profiles) == 0 && cfg.LLM.APIKey != "" {
		cfg.LLM.Profiles = []LLMProfile{{
			Name: "default", BaseURL: cfg.LLM.BaseURL, APIKey: cfg.LLM.APIKey, Model: cfg.LLM.Model,
		}}
	}

	if err := errors.Join(append(loadErrs, cfg.validate())...); err != nil {
		return nil, err
	}
	return cfg, nil
}

func configDir(configPath string) string {
	if strings.TrimSpace(configPath) == "" {
		return ""
	}
	return filepath.Dir(configPath)
}

func readProfileSecret(path, baseDir string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) && baseDir != "" {
		path = filepath.Join(baseDir, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", errors.New("secret file is empty")
	}
	return v, nil
}

// parseLLMProfiles reads llm.profiles either as a native config-file list or as
// a JSON array in CYCLOPS_LLM_PROFILES. api_key_file keeps the secret out of
// the config file/environment; relative paths resolve against the config file.
func parseLLMProfiles(v *viper.Viper, baseDir string) ([]LLMProfile, error) {
	raw := v.Get("llm.profiles")
	if raw == nil {
		return nil, nil
	}
	var out []LLMProfile
	switch x := raw.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, nil
		}
		if err := json.Unmarshal([]byte(x), &out); err != nil {
			return nil, fmt.Errorf("config: llm.profiles must be a JSON array of profiles: %w", err)
		}
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return nil, fmt.Errorf("config: llm.profiles: %w", err)
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("config: llm.profiles: %w", err)
		}
	}
	for i := range out {
		p := &out[i]
		p.Name = strings.TrimSpace(p.Name)
		p.BaseURL = strings.TrimSpace(p.BaseURL)
		p.Model = strings.TrimSpace(p.Model)
		if p.APIKeyFile != "" {
			sec, err := readProfileSecret(p.APIKeyFile, baseDir)
			if err != nil {
				return nil, fmt.Errorf("config: llm.profiles[%d].api_key_file: %w", i, err)
			}
			p.APIKey = sec
			p.APIKeyFile = ""
		}
		p.APIKey = strings.TrimSpace(p.APIKey)
	}
	return out, nil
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

	if c.Server.JWTSecretPrevious != "" && len(c.Server.JWTSecretPrevious) < 32 {
		errs = append(errs, errors.New("config: server.jwt_secret_previous must be at least 32 bytes when set"))
	}
	if c.LLM.DailyTokenQuota < 0 {
		errs = append(errs, errors.New("config: llm.daily_token_quota must be >= 0"))
	}
	seenProfiles := map[string]bool{}
	for i, p := range c.LLM.Profiles {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			errs = append(errs, fmt.Errorf("config: llm.profiles[%d].name is required", i))
		} else if seenProfiles[strings.ToLower(name)] {
			errs = append(errs, fmt.Errorf("config: duplicate llm profile name %q", name))
		} else {
			seenProfiles[strings.ToLower(name)] = true
		}
		if strings.TrimSpace(p.APIKey) == "" {
			errs = append(errs, fmt.Errorf("config: llm.profiles[%d] (%s) api_key is required", i, name))
		}
		if p.TimeoutSeconds < 0 {
			errs = append(errs, fmt.Errorf("config: llm.profiles[%d] timeout_seconds must be >= 0", i))
		}
		if math.IsNaN(p.InputCostPerMillionUSD) || math.IsInf(p.InputCostPerMillionUSD, 0) ||
			math.IsNaN(p.OutputCostPerMillionUSD) || math.IsInf(p.OutputCostPerMillionUSD, 0) ||
			p.InputCostPerMillionUSD < 0 || p.OutputCostPerMillionUSD < 0 {
			errs = append(errs, fmt.Errorf("config: llm.profiles[%d] costs must be finite and >= 0", i))
		}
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
