package oskeychain_test

import (
	"errors"
	"testing"

	"myterm/pkg/oskeychain"
)

func TestMemoryKeychainStoreLoadDeleteLifecycle(t *testing.T) {
	mem := oskeychain.NewMemoryBackend()
	oskeychain.SetOverrideBackend(mem)
	defer oskeychain.SetOverrideBackend(nil)

	if !oskeychain.Available() {
		t.Fatal("expected override backend to report Available()=true")
	}
	if _, err := oskeychain.Load("", "vault-main"); !errors.Is(err, oskeychain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound before store, got %v", err)
	}
	if err := oskeychain.Store("", "vault-main", "S3cure-Master-Key!"); err != nil {
		t.Fatalf("Store failed: %v", err)
	}
	got, err := oskeychain.Load("", "vault-main")
	if err != nil || got != "S3cure-Master-Key!" {
		t.Fatalf("Load mismatch: got %q, err=%v", got, err)
	}
	if err := oskeychain.Delete("", "vault-main"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := oskeychain.Load("", "vault-main"); !errors.Is(err, oskeychain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}
