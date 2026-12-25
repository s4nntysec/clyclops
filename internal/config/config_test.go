package config

import (
	"os"
	"strings"
	"testing"
)

// setValidEnv populates the minimum set of environment variables required for a
// successful Load, using t.Setenv so cleanup is automatic.
func setValidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CYCLOPS_DB_URL", "postgresql://cyclops:pw@localhost:5432/cyclops")
	t.Setenv("CYCLOPS_OPENAEV_BASE_URL", "http://openaev:9000")
	t.Setenv("CYCLOPS_FORTISIEM_BASE_URL", "http://siem:9001")
	t.Setenv("CYCLOPS_SERVER_JWT_SECRET", "unit-test-secret")
	t.Setenv("CYCLOPS_CANARY_HOSTS", "canary-01,canary-02")
}

func TestLoadFromEnvVars(t *testing.T) {
	setValidEnv(t)
	t.Setenv("CYCLOPS_OPENAEV_API_KEY", "key-123")
	t.Setenv("CYCLOPS_FORTISIEM_USERNAME", "cyclops_ro")
	t.Setenv("CYCLOPS_FORTISIEM_PASSWORD", "siem-pw")
	t.Setenv("CYCLOPS_CANARY_USERS", " synthetic-01 , synthetic-02 ")
	t.Setenv("CYCLOPS_SERVER_PORT", "9090")
	t.Setenv("CYCLOPS_SECRET_BACKEND", "vault")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.DB.URL != "postgresql://cyclops:pw@localhost:5432/cyclops" {
		t.Errorf("DB.URL = %q", cfg.DB.URL)
	}
	if cfg.OpenAEV.APIKey != "key-123" {
		t.Errorf("OpenAEV.APIKey = %q", cfg.OpenAEV.APIKey)
	}
	if cfg.SIEM.Username != "cyclops_ro" || cfg.SIEM.Password != "siem-pw" {
		t.Errorf("SIEM creds = %q / %q", cfg.SIEM.Username, cfg.SIEM.Password)
	}
	if cfg.Server.Port != 9090 {
		t.Errorf("Server.Port = %d, want 9090", cfg.Server.Port)
	}
	if cfg.Secrets != SecretBackendVault {
		t.Errorf("Secrets = %q, want vault", cfg.Secrets)
	}
	if len(cfg.Scope.CanaryHosts) != 2 || cfg.Scope.CanaryHosts[0] != "canary-01" {
		t.Errorf("CanaryHosts = %v", cfg.Scope.CanaryHosts)
	}
	// Whitespace-trimmed, comma-split user list.
	if len(cfg.Scope.CanaryUsers) != 2 || cfg.Scope.CanaryUsers[1] != "synthetic-02" {
		t.Errorf("CanaryUsers = %v", cfg.Scope.CanaryUsers)
	}
}

func TestMissingRequiredFieldsError(t *testing.T) {
	// No env set at all: every required field is missing.
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for missing required fields, got nil")
	}
	for _, want := range []string{"db.url", "openaev.base_url", "siem.base_url", "server.jwt_secret", "canary_hosts"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing expected mention of %q", err.Error(), want)
		}
	}
}

func TestEmptyCanaryHostsError(t *testing.T) {
	setValidEnv(t)
	t.Setenv("CYCLOPS_CANARY_HOSTS", "  ,  , ") // only blanks → empty after trim
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error for empty canary hosts, got nil")
	}
	if !strings.Contains(err.Error(), "canary_hosts") {
		t.Errorf("error %q does not mention canary_hosts", err.Error())
	}
}

func TestAllErrorsReturnedAtOnce(t *testing.T) {
	// Provide only one required field; several others remain invalid.
	t.Setenv("CYCLOPS_DB_URL", "postgresql://x")
	t.Setenv("CYCLOPS_SECRET_BACKEND", "not-a-backend")
	_, err := Load("")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	msg := err.Error()
	mentions := 0
	for _, want := range []string{"openaev.base_url", "siem.base_url", "server.jwt_secret", "canary_hosts", "secret_backend"} {
		if strings.Contains(msg, want) {
			mentions++
		}
	}
	if mentions < 4 {
		t.Errorf("expected multiple errors reported together, got %d distinct mentions in %q", mentions, msg)
	}
}

func TestDefaultValues(t *testing.T) {
	setValidEnv(t) // required fields only; everything else defaulted
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Server.Port != defaultPort {
		t.Errorf("Server.Port = %d, want default %d", cfg.Server.Port, defaultPort)
	}
	if cfg.Server.SessionTTLHours != defaultSessionTTLHours {
		t.Errorf("SessionTTLHours = %d, want %d", cfg.Server.SessionTTLHours, defaultSessionTTLHours)
	}
	if cfg.DB.PoolSize != defaultDBPoolSize {
		t.Errorf("DB.PoolSize = %d, want %d", cfg.DB.PoolSize, defaultDBPoolSize)
	}
	if cfg.SIEM.RateLimitRPS != defaultSIEMRateLimitRPS {
		t.Errorf("SIEM.RateLimitRPS = %v, want %v", cfg.SIEM.RateLimitRPS, defaultSIEMRateLimitRPS)
	}
	if cfg.Scope.MaxEventsPerCampaign != defaultMaxEventsPerCampaign {
		t.Errorf("MaxEventsPerCampaign = %d, want %d", cfg.Scope.MaxEventsPerCampaign, defaultMaxEventsPerCampaign)
	}
	// Secret backend defaults to env.
	if cfg.Secrets != SecretBackendEnv {
		t.Errorf("Secrets = %q, want default env", cfg.Secrets)
	}
}

func TestMustLoadPanicsOnError(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("MustLoad did not panic on invalid config")
		}
	}()
	_ = MustLoad("") // nothing set → invalid → panic
}

func TestSIEMTLSPinAndCAFile(t *testing.T) {
	setValidEnv(t)
	pin := strings.Repeat("ab", 32)
	t.Setenv("CYCLOPS_FORTISIEM_TLS_PIN_SHA256", pin)
	t.Setenv("CYCLOPS_FORTISIEM_CA_FILE", "/etc/ca.pem")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SIEM.TLSPinSHA256 != pin || cfg.SIEM.CAFile != "/etc/ca.pem" {
		t.Errorf("siem = %+v", cfg.SIEM)
	}
	for _, bad := range []string{"zz", strings.Repeat("a", 63), strings.Repeat("g", 64)} {
		t.Setenv("CYCLOPS_FORTISIEM_TLS_PIN_SHA256", bad)
		if _, err := Load(""); err == nil {
			t.Errorf("pin %q accepted", bad)
		}
	}
}

func TestLLMConfig(t *testing.T) {
	setValidEnv(t)
	cfg, err := Load("")
	if err != nil || cfg.LLM.APIKey != "" {
		t.Fatalf("default: %+v %v", cfg.LLM, err)
	}
	t.Setenv("CYCLOPS_LLM_API_KEY", " sk-x ")
	t.Setenv("CYCLOPS_LLM_MODEL", "m1")
	t.Setenv("CYCLOPS_LLM_BASE_URL", "https://llm.example")
	cfg, err = Load("")
	if err != nil || cfg.LLM.APIKey != "sk-x" || cfg.LLM.Model != "m1" || cfg.LLM.BaseURL != "https://llm.example" {
		t.Errorf("llm = %+v %v", cfg.LLM, err)
	}
}

func TestLLMProfilesFromJSONEnvAndQuota(t *testing.T) {
	setValidEnv(t)
	keyFile := t.TempDir() + "/key.txt"
	if err := os.WriteFile(keyFile, []byte("  sk-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	profiles := `[
	  {"name":"primary","api_key":"sk-a","model":"m1","base_url":"https://a.example","timeout_seconds":30,"input_cost_per_million_usd":3,"output_cost_per_million_usd":15},
	  {"name":"backup","api_key_file":"` + keyFile + `","model":"m2","base_url":"https://b.example","input_cost_per_million_usd":0.5}
	]`
	t.Setenv("CYCLOPS_LLM_PROFILES", profiles)
	t.Setenv("CYCLOPS_LLM_DAILY_TOKEN_QUOTA", "250000")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.DailyTokenQuota != 250000 || len(cfg.LLM.Profiles) != 2 {
		t.Fatalf("llm = %+v", cfg.LLM)
	}
	p := cfg.LLM.Profiles[0]
	if p.Name != "primary" || p.APIKey != "sk-a" || p.BaseURL != "https://a.example" || p.TimeoutSeconds != 30 ||
		p.InputCostPerMillionUSD != 3 || p.OutputCostPerMillionUSD != 15 {
		t.Errorf("primary = %+v", p)
	}
	b := cfg.LLM.Profiles[1]
	if b.Name != "backup" || b.APIKey != "sk-from-file" || b.APIKeyFile != "" || b.InputCostPerMillionUSD != 0.5 {
		t.Errorf("backup = %+v", b)
	}
}

func TestLLMProfilesFromConfigFileResolveRelativeKeyFile(t *testing.T) {
	setValidEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/backup.key", []byte("sk-rel"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := dir + "/cyclops.yaml"
	yaml := `llm:
  daily_token_quota: 1234
  profiles:
    - name: primary
      api_key: sk-yaml
      model: m1
      base_url: https://a.example
      input_cost_per_million_usd: 2.5
    - name: local
      api_key_file: backup.key
      model: m2
      base_url: http://127.0.0.1:11434
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.DailyTokenQuota != 1234 || len(cfg.LLM.Profiles) != 2 || cfg.LLM.Profiles[1].APIKey != "sk-rel" ||
		cfg.LLM.Profiles[0].InputCostPerMillionUSD != 2.5 {
		t.Errorf("profiles = %+v", cfg.LLM)
	}
}

func TestFileSecretsTakePrecedenceAndFailLoudly(t *testing.T) {
	setValidEnv(t)
	dir := t.TempDir()
	write := func(name, v string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("CYCLOPS_DB_URL_FILE", write("db", "postgres://file:pw@localhost/cyclops\n"))
	t.Setenv("CYCLOPS_OPENAEV_API_KEY_FILE", write("oaev", "oaev-from-file"))
	t.Setenv("CYCLOPS_FORTISIEM_PASSWORD_FILE", write("siem", "siem-from-file"))
	t.Setenv("CYCLOPS_SERVER_JWT_SECRET_FILE", write("jwt", strings.Repeat("j", 40)))
	t.Setenv("CYCLOPS_SERVER_JWT_SECRET_PREVIOUS_FILE", write("jwtprev", strings.Repeat("p", 40)))
	t.Setenv("CYCLOPS_AUTH_INITIAL_ADMIN_PASSWORD_FILE", write("admin", "admin-pass-from-file"))
	t.Setenv("CYCLOPS_LLM_API_KEY_FILE", write("llm", "llm-from-file"))
	t.Setenv("CYCLOPS_OPENAEV_API_KEY", "raw-env-loses")
	t.Setenv("CYCLOPS_LLM_MODEL", "m1")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DB.URL != "postgres://file:pw@localhost/cyclops" || cfg.OpenAEV.APIKey != "oaev-from-file" ||
		cfg.SIEM.Password != "siem-from-file" || cfg.Server.JWTSecret != strings.Repeat("j", 40) ||
		cfg.Server.JWTSecretPrevious != strings.Repeat("p", 40) || cfg.Auth.InitialAdminPassword != "admin-pass-from-file" ||
		cfg.LLM.APIKey != "llm-from-file" || len(cfg.LLM.Profiles) != 1 || cfg.LLM.Profiles[0].APIKey != "llm-from-file" {
		t.Errorf("secrets not loaded from _FILE: %+v", cfg)
	}
	t.Setenv("CYCLOPS_OPENAEV_API_KEY_FILE", dir+"/missing")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "CYCLOPS_OPENAEV_API_KEY_FILE") {
		t.Errorf("missing secret file error = %v", err)
	}
	empty := write("empty", " \n")
	t.Setenv("CYCLOPS_OPENAEV_API_KEY_FILE", empty)
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("empty secret file error = %v", err)
	}
}

func TestLLMAndRotationValidation(t *testing.T) {
	base := func() {
		setValidEnv(t)
		t.Setenv("CYCLOPS_LLM_DAILY_TOKEN_QUOTA", "0")
	}
	t.Run("negative quota", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_LLM_DAILY_TOKEN_QUOTA", "-1")
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "daily_token_quota") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("duplicate profile names", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_LLM_PROFILES", `[{"name":"a","api_key":"k"},{"name":"A","api_key":"k"}]`)
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("profile missing key", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_LLM_PROFILES", `[{"name":"a"}]`)
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "api_key") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("negative cost", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_LLM_PROFILES", `[{"name":"a","api_key":"k","output_cost_per_million_usd":-1}]`)
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "costs") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("bad profiles json", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_LLM_PROFILES", `not-json`)
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "llm.profiles") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("short previous jwt secret", func(t *testing.T) {
		base()
		t.Setenv("CYCLOPS_SERVER_JWT_SECRET_PREVIOUS", "too-short")
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "jwt_secret_previous") {
			t.Errorf("err = %v", err)
		}
	})
}
