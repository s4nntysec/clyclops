package config

import (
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
