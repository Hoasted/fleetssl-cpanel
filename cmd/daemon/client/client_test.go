package client

import (
	"crypto/elliptic"
	"testing"
)

func TestKeyTypeStringToParams(t *testing.T) {
	tests := []struct {
		in      string
		want    CryptoParams
		wantErr bool
	}{
		{in: "rsa:2048", want: CryptoParams{Type: KeyTypeRSA, RsaKeySize: 2048}},
		{in: "rsa:3072", want: CryptoParams{Type: KeyTypeRSA, RsaKeySize: 3072}},
		{in: "rsa:4096", want: CryptoParams{Type: KeyTypeRSA, RsaKeySize: 4096}},
		{in: "ecdsa:p-256", want: CryptoParams{Type: KeyTypeECDSA, Curve: elliptic.P256()}},
		{in: "ecdsa:p-384", want: CryptoParams{Type: KeyTypeECDSA, Curve: elliptic.P384()}},
		{in: "", wantErr: true},
		{in: "rsa", wantErr: true},
		{in: "rsa:", wantErr: true},
		{in: "rsa:abc", wantErr: true},
		{in: "rsa:1024", wantErr: true},
		{in: "rsa:8192", wantErr: true},
		{in: "rsa:99999", wantErr: true},
		{in: "rsa:-2048", wantErr: true},
		{in: "rsa:3072:1", wantErr: true},
		{in: "ecdsa:p-521", wantErr: true},
		{in: "ecdsa:P-384", wantErr: true},
		{in: "dsa:2048", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := KeyTypeStringToParams(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Type != tt.want.Type || got.RsaKeySize != tt.want.RsaKeySize || got.Curve != tt.want.Curve {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestCryptoParamsStringRoundTrip(t *testing.T) {
	for _, s := range []string{"rsa:2048", "rsa:3072", "rsa:4096", "ecdsa:p-256", "ecdsa:p-384"} {
		params, err := KeyTypeStringToParams(s)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", s, err)
		}
		if got := params.String(); got != s {
			t.Errorf("%s: String() = %q", s, got)
		}
	}
}

func TestDefaultsAreValid(t *testing.T) {
	if !IsAllowedRsaKeySize(DefaultRsaKeySize) {
		t.Errorf("default RSA key size %d is not an allowed size", DefaultRsaKeySize)
	}
	params, err := KeyTypeStringToParams(DefaultKeyType + ":" + DefaultEcdsaCurve)
	if err != nil {
		t.Fatalf("default key type is not valid: %v", err)
	}
	if params.String() != "ecdsa:p-384" {
		t.Errorf("default key type = %q, want ecdsa:p-384", params.String())
	}
}

func TestNormalizeRsaKeySize(t *testing.T) {
	tests := map[int]int{
		0: 2048, 1024: 2048, 2048: 2048, 2500: 3072, 3072: 3072,
		3500: 4096, 4096: 4096, 8192: 4096,
	}
	for in, want := range tests {
		if got := normalizeRsaKeySize(in); got != want {
			t.Errorf("normalizeRsaKeySize(%d) = %d, want %d", in, got, want)
		}
	}
}
