package main

import (
	"context"
	"reflect"
	"testing"

	"github.com/soow-sigma/cyclops/internal/config"
	"github.com/soow-sigma/cyclops/internal/openaev"
)

func TestEnvList(t *testing.T) {
	t.Setenv("X_LIST", " 1, 4688 ,, ")
	if got := envList("X_LIST"); !reflect.DeepEqual(got, []string{"1", "4688"}) {
		t.Errorf("got %q", got)
	}
	if got := envList("X_UNSET_LIST"); got != nil {
		t.Errorf("unset = %q", got)
	}
}

func TestReporterIsOffUnlessAnIDIsConfigured(t *testing.T) {
	c := openaev.New(config.OpenAEVConfig{BaseURL: "http://127.0.0.1:1"}, config.ScopeConfig{})
	t.Setenv("CYCLOPS_OPENAEV_COLLECTOR_ID", "")
	if r, err := openaevReporter(context.Background(), c); r != nil || err != nil {
		t.Errorf("disabled must be nil,nil: %v %v", r, err)
	}
	t.Setenv("CYCLOPS_OPENAEV_COLLECTOR_ID", "not-a-uuid")
	if _, err := openaevReporter(context.Background(), c); err == nil {
		t.Error("invalid id accepted")
	}
	t.Setenv("CYCLOPS_OPENAEV_COLLECTOR_ID", "6027c0a6-b6aa-5b8c-8d3d-acbb26a13b95")
	t.Setenv("CYCLOPS_OPENAEV_COLLECTOR_ANSWERS", "PREVENTION")
	if _, err := openaevReporter(context.Background(), c); err == nil {
		t.Error("unsupported answer type accepted")
	}
}

func TestEnvInt(t *testing.T) {
	t.Setenv("X_INT", "7")
	if envInt("X_INT", 30) != 7 || envInt("X_UNSET_INT", 30) != 30 {
		t.Error("envInt basics")
	}
	t.Setenv("X_INT", "0")
	if envInt("X_INT", 30) != 0 {
		t.Error("0 must be accepted: it disables a limit")
	}
	for _, bad := range []string{"-1", "abc", "1.5"} {
		t.Setenv("X_INT", bad)
		if envInt("X_INT", 30) != 30 {
			t.Errorf("%q must fall back to the default", bad)
		}
	}
}
