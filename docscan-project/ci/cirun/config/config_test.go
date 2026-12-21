package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Push.Remote != "docscan" || c.Release.SigningKeyRef == "" || c.OutDir != "ci-out" {
		t.Fatalf("example config: %+v", c)
	}
}

func TestUnknownFieldIsAnError(t *testing.T) {
	_, err := Load(write(t, "version: 1\nplatfroms: {}\n"))
	if err == nil || !strings.Contains(err.Error(), "platfroms") {
		t.Fatalf("expected an error about the typo, got %v", err)
	}
}

func TestSecretRefs(t *testing.T) {
	os.Setenv("CIRUN_TEST_SECRET", "s3")
	hosts := filepath.Join(t.TempDir(), "hosts.json")
	os.WriteFile(hosts, []byte(`{"216":{"user":"u","password":"p"}}`), 0o600)
	r := NewResolver(Secrets{HostsFile: hosts})
	for ref, want := range map[string]string{"env:CIRUN_TEST_SECRET": "s3", "hosts:216": "p", "hosts:216.user": "u", "": ""} {
		if got, err := r.Get(ref); err != nil || got != want {
			t.Fatalf("%s: %q %v", ref, got, err)
		}
	}
	if _, err := r.Get("plain-password"); err == nil {
		t.Fatal("a value without a known prefix must be rejected")
	}
}
