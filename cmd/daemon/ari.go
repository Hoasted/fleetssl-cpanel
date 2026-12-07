package daemon

import (
	"crypto/x509"
	"sync"
	"time"

	"bitbucket.org/letsencrypt-cpanel/letsencrypt-cpanel/cmd/common"
	"github.com/letsencrypt-cpanel/cpanelgo/cpanel"
)

var (
	// renewalChecker decides renewal timing (ARI with fallback). It uses the
	// production (or use-staging) directory, the same one renewals issue from.
	// Tests replace it before first use.
	renewalChecker     *common.RenewalChecker
	renewalCheckerOnce sync.Once
)

func getRenewalChecker() *common.RenewalChecker {
	renewalCheckerOnce.Do(func() {
		if renewalChecker == nil {
			renewalChecker = common.NewRenewalChecker(common.BoulderUrl)
		}
	})
	return renewalChecker
}

// certificateRenewalDue is the shared renewal decision for every site. A nil
// certificate (missing or invalid) is always due.
func certificateRenewalDue(cert *x509.Certificate) bool {
	return getRenewalChecker().Decide(cert, config.RenewalCountdownDays, RenewalsInterval*time.Hour).Renew
}

// legacyRenewalDue is the old countdown rule, for certificates known only by
// their expiry.
func legacyRenewalDue(expiry time.Time) bool {
	return !expiry.After(time.Now().Add(time.Duration(config.RenewalCountdownDays) * 24 * time.Hour))
}

// pemRenewalDue decides for a stored leaf PEM, using the old rule on
// legacyExpiry (the stored or cPanel-reported expiry) when the PEM cannot be
// parsed. A known legacyExpiry that has already passed always means renew.
func pemRenewalDue(leafPEM string, legacyExpiry time.Time) bool {
	if legacyExpiry.Unix() > 0 && !legacyExpiry.After(time.Now()) {
		return true
	}
	cert, err := common.DecodeToCert(leafPEM)
	if err != nil {
		return legacyRenewalDue(legacyExpiry)
	}
	return certificateRenewalDue(cert)
}

// hostsWithDueMarkedExpired returns the installed hosts with every certificate
// that is due for renewal (ARI or fallback rule) marked as already expired.
// Due hosts are kept, not dropped: HasValidDomain counts every host when it
// decides whether an exact-name certificate exists (which stops a wildcard on
// another vhost from covering the name), and then skips expired ones.
// Self-signed hosts are left as they are (HasValidDomain ignores them).
func hostsWithDueMarkedExpired(hosts cpanel.InstalledHostsApiResponse) cpanel.InstalledHostsApiResponse {
	out := make([]cpanel.InstalledCertificate, 0, len(hosts.Data))
	for _, h := range hosts.Data {
		if int64(h.Certificate.IsSelfSigned) != 1 && pemRenewalDue(h.CertificateText, h.Certificate.Expiry()) {
			h.Certificate.NotAfter = 1 // in the past: fails any cutoff of time.Now()
		}
		out = append(out, h)
	}
	return cpanel.InstalledHostsApiResponse{Data: out}
}

// parseLeafOrNil parses a stored leaf PEM, or returns nil (first issuance,
// cleared after revocation, or unparseable).
func parseLeafOrNil(leafPEM string) *x509.Certificate {
	if leafPEM == "" {
		return nil
	}
	cert, err := common.DecodeToCert(leafPEM)
	if err != nil {
		return nil
	}
	return cert
}

// replacesCert parses a stored leaf PEM for the order's ARI "replaces" field.
// It returns nil unless the renewal checker already received an ARI window for
// that certificate (proof the same CA issued it); it never makes a request.
func replacesCert(leafPEM string) *x509.Certificate {
	cert := parseLeafOrNil(leafPEM)
	if cert == nil || !getRenewalChecker().HasRenewalInfo(cert) {
		return nil
	}
	return cert
}
