//go:build linux && !android

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadinessExpiresAndNegativeUpdatesCloseImmediately(t *testing.T) {
	state := new(cachedReadiness)
	if state.current() {
		t.Fatal("new service starts ready")
	}
	state.update(true)
	if !state.current() {
		t.Fatal("fresh evidence rejected")
	}
	state.checked = time.Now().Add(-6 * time.Second)
	if state.current() {
		t.Fatal("stale evidence accepted")
	}
	state.update(false)
	if state.current() {
		t.Fatal("failed egress accepted")
	}
}

func TestPrivateConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	value := config{
		Version: 1, PairID: "11223344-5566-7788-9900-aabbccddeeff",
		Address: "172.30.255.1", AdminPort: 62000, ClientPort: 62001,
		Resolvers: []string{"1.1.1.1"},
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path); err != nil {
		t.Fatal("valid private file rejected")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := load(path); err == nil {
		t.Fatal("public configuration accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := load(link); err == nil {
		t.Fatal("symlink accepted")
	}
	for _, invalid := range []string{
		`{}`, string(raw) + `{}`, `{"version":1,"unknown":true}`,
	} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := load(path); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}
