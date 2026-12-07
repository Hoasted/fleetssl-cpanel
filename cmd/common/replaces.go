package common

import (
	"crypto/x509"
	"errors"
	"strings"

	"github.com/eggsampler/acme/v3"
	log "github.com/sirupsen/logrus"
)

// replacementCandidate returns the certificate to name in the order's ARI
// "replaces" field, or nil. It makes no network request. It is only set when:
//   - this is not a dry-run (staging must never reference a production cert),
//   - the request names the certificate being renewed (callers only set
//     ReplacesCert for a certificate the issuing CA is known to have issued,
//     see RenewalChecker.HasRenewalInfo), and
//   - the issuance directory supports renewalInfo, and with it "replaces".
//
// If the CA still rejects the replacement, newOrder retries once without it.
func replacementCandidate(cli acme.Client, certReq CertificateRequest) *x509.Certificate {
	old := certReq.ReplacesCert
	if certReq.DryRun || old == nil || len(old.AuthorityKeyId) == 0 {
		return nil
	}
	if cli.Directory().RenewalInfo == "" {
		return nil
	}
	return old
}

// newOrder creates an order, as a replacement for old when old is non-nil.
// If the CA rejects the replacement, it retries exactly once as a normal order.
func newOrder(cli acme.Client, account acme.Account, ids []acme.Identifier, old *x509.Certificate) (acme.Order, error) {
	if old == nil {
		return cli.NewOrder(account, ids)
	}
	order, err := cli.ReplacementOrder(account, old, ids)
	if err != nil && shouldRetryWithoutReplaces(err) {
		log.WithError(err).WithField("serial", old.SerialNumber.String()).
			Warn("CA rejected the replacement order, retrying as a normal order")
		return cli.NewOrder(account, ids)
	}
	return order, err
}

// shouldRetryWithoutReplaces fails open: any problem document from the CA
// (alreadyReplaced, conflict, malformed "replaces", ...) leads to one retry
// without "replaces", so an unrecognised rejection cannot block renewal
// forever. Rate limits are not retried: replacement orders are exempt from
// some limits, so a normal order would only hit the limit again. Transport
// errors are not retried either.
func shouldRetryWithoutReplaces(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, acme.ErrRenewalInfoNotSupported) {
		return true
	}
	var p acme.Problem
	if errors.As(err, &p) {
		return !strings.HasSuffix(p.Type, ":rateLimited")
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "replace") || strings.Contains(msg, "conflict")
}
