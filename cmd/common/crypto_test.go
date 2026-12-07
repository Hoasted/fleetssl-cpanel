package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"bitbucket.org/letsencrypt-cpanel/letsencrypt-cpanel/cmd/daemon/client"
)

func testRSAKeyPEM(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return PkRSA{k}.AsPEM()
}

func testECDSAKeyPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return PkECDSA{k}.AsPEM()
}

func TestUpgradedKeyParams(t *testing.T) {
	rsa2048 := testRSAKeyPEM(t, 2048)
	rsa3072 := testRSAKeyPEM(t, 3072)
	rsa4096 := testRSAKeyPEM(t, 4096)
	p256 := testECDSAKeyPEM(t, elliptic.P256())
	p384 := testECDSAKeyPEM(t, elliptic.P384())

	ecdsaDefault := client.CryptoParams{Type: client.KeyTypeECDSA, RsaKeySize: 3072, Curve: elliptic.P384()}
	// setDefaultKeyType leaves the other family's setting alone, so 2048 / P-256 can still be on disk.
	oldSettings := client.CryptoParams{Type: client.KeyTypeECDSA, RsaKeySize: 2048, Curve: elliptic.P256()}
	rsaDefault := client.CryptoParams{Type: client.KeyTypeRSA, RsaKeySize: 3072, Curve: elliptic.P384()}
	rsa4096Config := client.CryptoParams{Type: client.KeyTypeRSA, RsaKeySize: 4096, Curve: elliptic.P384()}

	tests := []struct {
		name   string
		key    string
		params client.CryptoParams
		rekey  bool
		want   string
	}{
		{"rsa 2048 to 3072", rsa2048, ecdsaDefault, true, "rsa:3072"},
		{"rsa 2048 to 3072 with 2048 on disk", rsa2048, oldSettings, true, "rsa:3072"},
		{"rsa 3072 stays", rsa3072, rsaDefault, false, ""},
		{"rsa 4096 stays", rsa4096, rsaDefault, false, ""},
		{"rsa 4096 stays with 2048 on disk", rsa4096, oldSettings, false, ""},
		{"rsa 2048 with configured 4096", rsa2048, rsa4096Config, true, "rsa:4096"},
		{"rsa 3072 with configured 4096", rsa3072, rsa4096Config, true, "rsa:4096"},
		{"p-256 to p-384", p256, ecdsaDefault, true, "ecdsa:p-384"},
		{"p-256 to p-384 with p-256 on disk", p256, oldSettings, true, "ecdsa:p-384"},
		{"p-384 stays", p384, ecdsaDefault, false, ""},
		{"ecdsa key stays ecdsa with rsa default", p256, rsaDefault, true, "ecdsa:p-384"},
		{"p-384 stays with rsa default", p384, rsaDefault, false, ""},
		{"garbage", "garbage", ecdsaDefault, false, ""},
		{"empty", "", ecdsaDefault, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, rekey := UpgradedKeyParams(tt.key, tt.params)
			if rekey != tt.rekey {
				t.Fatalf("rekey = %v, want %v", rekey, tt.rekey)
			}
			if rekey && got.String() != tt.want {
				t.Errorf("params = %s, want %s", got.String(), tt.want)
			}
		})
	}
}

func TestRenewalPrivateKeyFunc(t *testing.T) {
	params := client.CryptoParams{Type: client.KeyTypeRSA, RsaKeySize: 3072, Curve: elliptic.P384()}

	// A strong enough key is re-used as it is.
	p384 := testECDSAKeyPEM(t, elliptic.P384())
	k, err := RenewalPrivateKeyFunc("example.test", p384, params)()
	if err != nil || k.AsPEM() != p384 {
		t.Fatalf("p-384 key was not re-used: err=%v", err)
	}

	// A weak key gets a new key of the same family, not the configured RSA default.
	p256 := testECDSAKeyPEM(t, elliptic.P256())
	k, err = RenewalPrivateKeyFunc("example.test", p256, params)()
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := k.(PkECDSA)
	if !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("p-256 key was not upgraded to p-384: %T", k)
	}

	// An unreadable key keeps failing like before instead of being replaced.
	if _, err := RenewalPrivateKeyFunc("example.test", "garbage", params)(); err == nil {
		t.Fatal("expected an error for an unreadable key")
	}

	// Without a stored key a new key is made from the configured parameters.
	ecdsaParams := client.CryptoParams{Type: client.KeyTypeECDSA, RsaKeySize: 3072, Curve: elliptic.P256()}
	k, err = RenewalPrivateKeyFunc("example.test", "", ecdsaParams)()
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := k.(PkECDSA); !ok || ec.Curve != elliptic.P256() {
		t.Fatalf("new key does not follow the configured parameters: %T", k)
	}
}
