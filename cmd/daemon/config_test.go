package daemon

import "testing"

func TestApplyCryptoDefaults(t *testing.T) {
	var empty Config
	applyCryptoDefaults(&empty)
	if empty.CryptoKeyType != "ecdsa" || empty.CryptoRsaKeySize != 3072 || empty.CryptoEcdsaCurve != "p-384" {
		t.Errorf("defaults = %q/%d/%q, want ecdsa/3072/p-384",
			empty.CryptoKeyType, empty.CryptoRsaKeySize, empty.CryptoEcdsaCurve)
	}

	// Values already stored in the config file are kept.
	stored := Config{CryptoKeyType: "rsa", CryptoRsaKeySize: 2048, CryptoEcdsaCurve: "p-256"}
	applyCryptoDefaults(&stored)
	if stored.CryptoKeyType != "rsa" || stored.CryptoRsaKeySize != 2048 || stored.CryptoEcdsaCurve != "p-256" {
		t.Errorf("stored values were overwritten: %q/%d/%q",
			stored.CryptoKeyType, stored.CryptoRsaKeySize, stored.CryptoEcdsaCurve)
	}
}

func TestSetDefaultKeyType(t *testing.T) {
	base := Config{CryptoKeyType: "ecdsa", CryptoRsaKeySize: 2048, CryptoEcdsaCurve: "p-256"}

	tests := []struct {
		in      string
		want    Config
		wantErr bool
	}{
		// rsa:* used to panic on a nil curve and drop the whole settings update.
		{in: "rsa:3072", want: Config{CryptoKeyType: "rsa", CryptoRsaKeySize: 3072, CryptoEcdsaCurve: "p-256"}},
		{in: "rsa:4096", want: Config{CryptoKeyType: "rsa", CryptoRsaKeySize: 4096, CryptoEcdsaCurve: "p-256"}},
		{in: "ecdsa:p-384", want: Config{CryptoKeyType: "ecdsa", CryptoRsaKeySize: 2048, CryptoEcdsaCurve: "p-384"}},
		{in: "rsa:1024", want: base, wantErr: true},
		{in: "garbage", want: base, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			c := base
			err := setDefaultKeyType(&c, tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if c.CryptoKeyType != tt.want.CryptoKeyType || c.CryptoRsaKeySize != tt.want.CryptoRsaKeySize ||
				c.CryptoEcdsaCurve != tt.want.CryptoEcdsaCurve {
				t.Errorf("got %q/%d/%q, want %q/%d/%q",
					c.CryptoKeyType, c.CryptoRsaKeySize, c.CryptoEcdsaCurve,
					tt.want.CryptoKeyType, tt.want.CryptoRsaKeySize, tt.want.CryptoEcdsaCurve)
			}
		})
	}
}
