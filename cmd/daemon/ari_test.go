package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"bitbucket.org/letsencrypt-cpanel/letsencrypt-cpanel/cmd/common"
	"github.com/letsencrypt-cpanel/cpanelgo"
	"github.com/letsencrypt-cpanel/cpanelgo/cpanel"
)

func TestMain(m *testing.M) {
	// Daemon tests must never ask the real CA for renewal information.
	renewalChecker = common.NewRenewalChecker("")
	os.Exit(m.Run())
}

// ariTestCertificate returns a PEM certificate with a lifetime of
// lifetimeDays, of which leftDays remain.
func ariTestCertificate(t *testing.T, name string, lifetimeDays, leftDays int) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(time.Duration(leftDays) * 24 * time.Hour)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{name},
		NotBefore: notAfter.Add(-time.Duration(lifetimeDays) * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPEMRenewalDue(t *testing.T) {
	savedConfig := config
	defer func() { config = savedConfig }()
	config.RenewalCountdownDays = 32
	now := time.Now()
	for _, tc := range []struct {
		name   string
		pem    string
		expiry time.Time
		want   bool
	}{
		{"one year left", ariTestCertificate(t, "example.test", 365, 365), time.Time{}, false},
		{"20 days left of one year", ariTestCertificate(t, "example.test", 365, 20), time.Time{}, true},
		{"unparseable, legacy expiry far", "invalid PEM", now.Add(90 * 24 * time.Hour), false},
		{"unparseable, legacy expiry near", "invalid PEM", now.Add(10 * 24 * time.Hour), true},
		{"stored expiry has passed", ariTestCertificate(t, "example.test", 365, 365), now.Add(-time.Minute), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pemRenewalDue(tc.pem, tc.expiry); got != tc.want {
				t.Fatalf("due=%v want=%v", got, tc.want)
			}
		})
	}
	if !certificateRenewalDue(nil) {
		t.Fatal("a missing certificate must be due")
	}
}

func TestHostsWithDueMarkedExpired(t *testing.T) {
	savedConfig := config
	defer func() { config = savedConfig }()
	config.RenewalCountdownDays = 32
	now := time.Now()
	healthy := cpanel.InstalledCertificate{CertificateText: ariTestCertificate(t, "healthy.test", 90, 60), FQDNs: []string{"healthy.test"}}
	expiring := cpanel.InstalledCertificate{CertificateText: ariTestCertificate(t, "expiring.test", 90, 5), FQDNs: []string{"expiring.test"}}
	metaOnly := cpanel.InstalledCertificate{FQDNs: []string{"meta.test"}}
	metaOnly.Certificate.NotAfter = cpanelgo.MaybeInt64(now.Add(90 * 24 * time.Hour).Unix())
	metaExpiring := cpanel.InstalledCertificate{FQDNs: []string{"meta-expiring.test"}}
	metaExpiring.Certificate.NotAfter = cpanelgo.MaybeInt64(now.Add(10 * 24 * time.Hour).Unix())
	selfSigned := cpanel.InstalledCertificate{FQDNs: []string{"self.test"}}
	selfSigned.Certificate.IsSelfSigned = 1

	got := hostsWithDueMarkedExpired(cpanel.InstalledHostsApiResponse{Data: []cpanel.InstalledCertificate{healthy, expiring, metaOnly, metaExpiring, selfSigned}})
	if len(got.Data) != 5 {
		t.Fatalf("hosts must be kept, got %d", len(got.Data))
	}
	wantMarked := map[string]bool{"healthy.test": false, "expiring.test": true, "meta.test": false, "meta-expiring.test": true, "self.test": false}
	for _, h := range got.Data {
		marked := h.Certificate.NotAfter == 1
		if marked != wantMarked[h.FQDNs[0]] {
			t.Fatalf("%s: marked expired=%v want=%v", h.FQDNs[0], marked, wantMarked[h.FQDNs[0]])
		}
	}
}

// A due exact-name certificate must still be renewed when a valid wildcard on
// another vhost covers the name: HasValidDomain ignores wildcards whenever an
// exact-name host exists, so the due host has to stay in the list.
func TestRenewalRequiredDueExactNameWithValidWildcard(t *testing.T) {
	savedConfig := config
	defer func() { config = savedConfig }()
	config.RenewalCountdownDays = 32
	now := time.Now()
	exact := cpanel.InstalledCertificate{CertificateText: ariTestCertificate(t, "shop.example.test", 365, 20), FQDNs: []string{"shop.example.test"}}
	exact.Certificate.Domains = []string{"shop.example.test"}
	exact.Certificate.NotAfter = cpanelgo.MaybeInt64(now.Add(20 * 24 * time.Hour).Unix())
	wildcard := cpanel.InstalledCertificate{CertificateText: ariTestCertificate(t, "*.example.test", 365, 200), FQDNs: []string{"example.test"}}
	wildcard.Certificate.Domains = []string{"*.example.test", "example.test"}
	wildcard.Certificate.NotAfter = cpanelgo.MaybeInt64(now.Add(200 * 24 * time.Hour).Unix())

	cert := &common.NVDataDomainCerts{Domain: "shop.example.test"}
	group := common.DomainList{"shop.example.test": common.DomainEntry{Domain: "shop.example.test"}}
	hosts := hostsWithDueMarkedExpired(cpanel.InstalledHostsApiResponse{Data: []cpanel.InstalledCertificate{exact, wildcard}})
	if !renewalRequired(cert, group, hosts, now) {
		t.Fatal("due exact-name certificate must be renewed despite a valid wildcard")
	}

	// Control: when the exact-name certificate is not due, no renewal.
	exact.CertificateText = ariTestCertificate(t, "shop.example.test", 365, 200)
	exact.Certificate.NotAfter = cpanelgo.MaybeInt64(now.Add(200 * 24 * time.Hour).Unix())
	hosts = hostsWithDueMarkedExpired(cpanel.InstalledHostsApiResponse{Data: []cpanel.InstalledCertificate{exact, wildcard}})
	if renewalRequired(cert, group, hosts, now) {
		t.Fatal("a certificate that is not due must not be renewed")
	}
}
