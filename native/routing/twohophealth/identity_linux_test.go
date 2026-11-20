//go:build linux && !android

package twohophealth

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func privateIdentityDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestIdentitySurvivesRetryAndDoesNotExposeSecrets(t *testing.T) {
	path := filepath.Join(privateIdentityDirectory(t), "identity.json")
	pair := "11223344-5566-7788-9900-aabbccddeeff"
	first, err := LoadOrCreateIdentity(path, pair)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateIdentity(path, pair)
	if err != nil || !bytes.Equal(first.SigningKey, second.SigningKey) || !bytes.Equal(first.AdminKey, second.AdminKey) {
		t.Fatal("retry rotated private identity")
	}
	public, err := first.Public()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 ||
		fields["adminKey"] != nil || fields["signingKey"] != nil || len(public.PublicKey) != 32 {
		t.Fatal("public identity contains private fields")
	}
	public.PublicKey[0] ^= 1
	again, _ := first.Public()
	if bytes.Equal(public.PublicKey, again.PublicKey) {
		t.Fatal("public key aliases private storage")
	}
	if _, err := LoadOrCreateIdentity(path, "a1223344-5566-7788-9900-aabbccddeeff"); err == nil {
		t.Fatal("another pair adopted stored identity")
	}
}

func TestConcurrentIdentityPublicationNeverRotatesWinner(t *testing.T) {
	path := filepath.Join(privateIdentityDirectory(t), "identity.json")
	pair := "11223344-5566-7788-9900-aabbccddeeff"
	var workers sync.WaitGroup
	results := make(chan *Identity, 8)
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			value, err := LoadOrCreateIdentity(path, pair)
			if err != nil {
				t.Error(err)
				return
			}
			results <- value
		}()
	}
	workers.Wait()
	close(results)
	var winner *Identity
	for value := range results {
		if winner == nil {
			winner = value
		} else if !bytes.Equal(winner.SigningKey, value.SigningKey) || !bytes.Equal(winner.AdminKey, value.AdminKey) {
			t.Fatal("concurrent worker replaced identity")
		}
	}
	if winner == nil {
		t.Fatal("no identity published")
	}
}

func TestUnsafeOrCorruptIdentityNeverReplaced(t *testing.T) {
	directory := privateIdentityDirectory(t)
	path := filepath.Join(directory, "identity.json")
	pair := "11223344-5566-7788-9900-aabbccddeeff"
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(path, pair); err == nil {
		t.Fatal("corrupt identity overwritten")
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "corrupt" {
		t.Fatal("corrupt identity changed")
	}
	link := filepath.Join(directory, "identity-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(link, pair); err == nil {
		t.Fatal("identity symlink accepted")
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(filepath.Join(directory, "new.json"), pair); err == nil {
		t.Fatal("public identity directory accepted")
	}
}

func TestIdentityRejectsWritableNonStickyAncestor(t *testing.T) {
	parent := privateIdentityDirectory(t)
	directory := filepath.Join(parent, "private")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "identity.json")
	if _, err := LoadOrCreateIdentity(path, "11223344-5566-7788-9900-aabbccddeeff"); err == nil {
		t.Fatal("identity accepted in replaceable ancestor")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("identity published under unsafe ancestor")
	}
}
