package priv

import (
	"os"
	"path/filepath"
	"testing"

	"jailops.net/jailops/internal/wireguard"
)

// The public key of a tunnel is the one of its private key, whatever a file beside it says: a crash or a full disk
// between two writes of rotate-keys once left public.key with the key before the rotation, and peers were given it.
func TestWireGuardPublicKeyIsThePrivateKeys(t *testing.T) {
	f, h := newWGFixture(t)
	c := f.client
	if _, err := c.WGKeys(adminCtx, wireguard.KeysReq{Name: "office"}); err != nil {
		t.Fatal(err)
	}
	rot, err := c.WGKeys(adminCtx, wireguard.KeysReq{Name: "office", Rotate: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(h.dir, "office")
	b, err := os.ReadFile(filepath.Join(dir, wgPrivFile))
	if err != nil {
		t.Fatal(err)
	}
	want, err := wgPublicKey(string(b[:len(b)-1]))
	if err != nil || rot.PublicKey != want {
		t.Fatalf("rotate answered %s, the private key's is %s (%v)", rot.PublicKey, want, err)
	}
	// what an interrupted rotation of an earlier release left: the new private key, the old public key
	stale := pubOf("the key before the rotation")
	os.WriteFile(filepath.Join(dir, "public.key"), []byte(stale+"\n"), 0o600)
	k, err := c.WGKeys(adminCtx, wireguard.KeysReq{Name: "office"})
	if err != nil || k.PublicKey != want {
		t.Errorf("keys after an interrupted rotation: %s, want %s (%v)", k.PublicKey, want, err)
	}
	p, err := c.WGPeerKeys(adminCtx, wireguard.PeerKeysReq{Name: "office"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.WGApply(adminCtx, serverApply(p.PublicKey))
	if err != nil || res.PublicKey != want {
		t.Errorf("apply after an interrupted rotation: %s, want %s (%v)", res.PublicKey, want, err)
	}
}

// wgPublicKey is X25519 of the private key and the base point, as `wg pubkey` computes it (RFC 7748, 6.1).
func TestWGPublicKeyIsX25519(t *testing.T) {
	got, err := wgPublicKey("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=")
	if err != nil || got != "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" {
		t.Errorf("%s %v", got, err)
	}
	if _, err := wgPublicKey("not a key"); err == nil {
		t.Error("a key that is not one")
	}
}
