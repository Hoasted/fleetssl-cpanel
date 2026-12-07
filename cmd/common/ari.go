package common

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/eggsampler/acme/v3"
	log "github.com/sirupsen/logrus"
)

// ACME Renewal Information (ARI, RFC 9773) based renewal timing.
//
// Order of a decision (RenewalChecker.Decide):
//  1. no certificate                                     -> renew
//  2. safety floor (no network): a short-lived cert with less than a third of
//     its lifetime left, or a long-lived cert under the old countdown rule  -> renew
//  3. ARI from the issuance directory: renew when the suggested window has
//     ended, or when a fixed point inside the window falls before the next check
//  4. ARI unavailable (unsupported, 4xx, timeout, breaker) -> FallbackRenewalDue
const (
	// Certificates up to this lifetime get the "a third of the lifetime" rule.
	// Longer (commercial, mostly non-ACME) certificates keep the countdown rule only.
	ariShortLifetime = 100 * 24 * time.Hour

	ariDefaultTimeout  = 10 * time.Second
	ariBreakerDuration = 30 * time.Minute
	ariClientMaxAge    = 24 * time.Hour
	ariFreshFor        = time.Hour      // reuse an ARI answer (or miss) within a run
	ariMaxFreshFor     = 24 * time.Hour // cap on a server-sent Retry-After
	ariCachePruneSize  = 4096
)

var (
	errARIDisabled      = errors.New("ARI disabled")
	errARIInvalidWindow = errors.New("CA returned an invalid suggested window")
)

// RenewalDecision says whether a certificate should be renewed and why.
type RenewalDecision struct {
	Renew bool
	// Source is "none", "floor", "ari", "ari-cached" or "fallback".
	Source      string
	Reason      string
	WindowStart time.Time
	WindowEnd   time.Time
	RenewAt     time.Time
}

func certLifetime(cert *x509.Certificate) time.Duration {
	return cert.NotAfter.Sub(cert.NotBefore)
}

func isShortLived(cert *x509.Certificate) bool {
	l := certLifetime(cert)
	return l > 0 && l <= ariShortLifetime
}

// FallbackRenewalDue is the renewal rule used when ARI is not available.
// It is never later than the old rule (fewer than countdownDays days left),
// and additionally renews short-lived certificates once less than a third of
// their lifetime remains (64-day cert: ~21.3 days left, 45-day cert: 15 days left).
func FallbackRenewalDue(cert *x509.Certificate, now time.Time, countdownDays int) (bool, string) {
	remaining := cert.NotAfter.Sub(now)
	if remaining <= 0 {
		return true, "certificate has expired"
	}
	lifetime := certLifetime(cert)
	if isShortLived(cert) && remaining < lifetime/3 {
		return true, "less than a third of the certificate lifetime remains"
	}
	countdown := time.Duration(countdownDays) * 24 * time.Hour
	// Loop guard: a countdown at least as long as the whole lifetime would make
	// every freshly issued certificate due again on the next run.
	if lifetime > 0 && countdown >= lifetime {
		countdown = lifetime / 2
	}
	if remaining < countdown {
		return true, fmt.Sprintf("fewer than %d days remain", int(countdown/(24*time.Hour)))
	}
	return false, ""
}

// renewalFloorDue applies regardless of ARI: ARI may never delay renewal past
// it. For short-lived certificates it is a third of the lifetime; long-lived
// certificates keep the old countdown rule, so ARI can only renew them earlier.
func renewalFloorDue(cert *x509.Certificate, now time.Time, countdownDays int) (bool, string) {
	if isShortLived(cert) {
		if remaining := cert.NotAfter.Sub(now); remaining < certLifetime(cert)/3 {
			return true, "less than a third of the certificate lifetime remains"
		}
		return false, ""
	}
	return FallbackRenewalDue(cert, now, countdownDays)
}

func validRenewalWindow(ri acme.RenewalInfo) bool {
	w := ri.SuggestedWindow
	return !w.Start.IsZero() && w.End.After(w.Start)
}

// ARIRenewAt picks a fixed point in the suggested window. The point is
// derived from the certificate itself, so repeated checks of the same
// certificate agree, while different certificates spread over the window.
// For short-lived certificates the window is cut off at the safety floor
// (a third of the lifetime left): Let's Encrypt centres its window on about
// that time, and points after it would all renew together at the floor.
func ARIRenewAt(cert *x509.Certificate, ri acme.RenewalInfo) time.Time {
	start, end := ri.SuggestedWindow.Start, ri.SuggestedWindow.End
	if isShortLived(cert) {
		if floor := cert.NotAfter.Add(-certLifetime(cert) / 3); floor.After(start) && floor.Before(end) {
			end = floor
		}
	}
	if !end.After(start) {
		return start
	}
	seed := cert.Raw
	if len(seed) == 0 && cert.SerialNumber != nil {
		seed = cert.SerialNumber.Bytes()
	}
	sum := sha256.Sum256(seed)
	frac := float64(binary.BigEndian.Uint64(sum[:8])) / float64(^uint64(0))
	return start.Add(time.Duration(frac * float64(end.Sub(start))))
}

// DecideWithARI decides from a valid ARI window. interval is the time until
// the next check: if the chosen point falls before it, renew now.
// A window that has already ended (e.g. the CA revoked or plans to revoke
// the certificate) means renew immediately.
func DecideWithARI(cert *x509.Certificate, ri acme.RenewalInfo, now time.Time, interval time.Duration) RenewalDecision {
	d := RenewalDecision{
		Source:      "ari",
		WindowStart: ri.SuggestedWindow.Start,
		WindowEnd:   ri.SuggestedWindow.End,
		RenewAt:     ARIRenewAt(cert, ri),
	}
	switch {
	case !d.WindowEnd.After(now):
		d.Renew, d.Reason = true, "suggested renewal window has passed"
	case !d.RenewAt.After(now.Add(interval)):
		d.Renew, d.Reason = true, "renewal point in the suggested window is before the next check"
	default:
		d.Reason = "renewal point in the suggested window not reached"
	}
	return d
}

type ariCacheEntry struct {
	until   time.Time // fresh until
	info    acme.RenewalInfo
	err     error // non-nil: a cached miss (4xx, invalid window)
	good    acme.RenewalInfo
	hasGood bool // last good window, used when a later fetch fails
}

// RenewalChecker decides renewals with ARI from one ACME directory. It reuses
// one ACME client (directory fetch) and caches answers per certificate. It is
// safe for concurrent use.
type RenewalChecker struct {
	Directory string        // "" disables ARI (fallback only)
	Timeout   time.Duration // HTTP timeout for ARI requests
	Now       func() time.Time

	mu           sync.Mutex
	client       *acme.Client
	clientAt     time.Time
	breakerUntil time.Time
	cache        map[string]*ariCacheEntry
}

func NewRenewalChecker(directory string) *RenewalChecker {
	return &RenewalChecker{Directory: directory, Timeout: ariDefaultTimeout}
}

func (rc *RenewalChecker) now() time.Time {
	if rc.Now != nil {
		return rc.Now()
	}
	return time.Now()
}

// Decide says whether cert should be renewed now. interval is the time until
// the next renewal check.
func (rc *RenewalChecker) Decide(cert *x509.Certificate, countdownDays int, interval time.Duration) RenewalDecision {
	d := rc.decide(cert, countdownDays, interval, rc.now())
	l := log.WithFields(log.Fields{"renewal_source": d.Source, "reason": d.Reason})
	if cert != nil {
		l = l.WithFields(log.Fields{"serial": fmt.Sprintf("%x", cert.SerialNumber), "not_after": cert.NotAfter})
		if len(cert.DNSNames) > 0 {
			l = l.WithField("name", cert.DNSNames[0])
		}
	}
	if !d.WindowStart.IsZero() {
		l = l.WithFields(log.Fields{"window_start": d.WindowStart, "window_end": d.WindowEnd, "renew_at": d.RenewAt})
	}
	if d.Renew {
		l.Info("Certificate renewal is due")
	} else {
		l.Debug("Certificate renewal is not due")
	}
	return d
}

func (rc *RenewalChecker) decide(cert *x509.Certificate, countdownDays int, interval time.Duration, now time.Time) RenewalDecision {
	if cert == nil {
		return RenewalDecision{Renew: true, Source: "none", Reason: "no valid certificate"}
	}
	if due, why := renewalFloorDue(cert, now, countdownDays); due {
		return RenewalDecision{Renew: true, Source: "floor", Reason: why}
	}
	ri, source, err := rc.renewalInfo(cert, now)
	if err == nil {
		d := DecideWithARI(cert, ri, now, interval)
		d.Source = source
		return d
	}
	due, why := FallbackRenewalDue(cert, now, countdownDays)
	if why == "" {
		why = "not due"
	}
	return RenewalDecision{Renew: due, Source: "fallback", Reason: fmt.Sprintf("%s (ARI: %v)", why, err)}
}

// renewalInfo returns a valid ARI window for cert, from the cache or the CA.
func (rc *RenewalChecker) renewalInfo(cert *x509.Certificate, now time.Time) (acme.RenewalInfo, string, error) {
	if rc.Directory == "" {
		return acme.RenewalInfo{}, "", errARIDisabled
	}
	if len(cert.AuthorityKeyId) == 0 {
		return acme.RenewalInfo{}, "", errors.New("certificate has no authority key identifier")
	}
	id, err := acme.GenerateARICertID(cert)
	if err != nil {
		return acme.RenewalInfo{}, "", err
	}

	rc.mu.Lock()
	entry := rc.cache[id]
	breaker := now.Before(rc.breakerUntil)
	rc.mu.Unlock()

	// The last good window is used even after it has ended: an ended window
	// (e.g. the CA asking for early renewal before a revocation) must still
	// mean "renew now" when a later request fails.
	lastGood := func(err error) (acme.RenewalInfo, string, error) {
		if entry != nil && entry.hasGood {
			return entry.good, "ari-cached", nil
		}
		return acme.RenewalInfo{}, "", err
	}

	if entry != nil && now.Before(entry.until) {
		if entry.err == nil {
			return entry.info, "ari-cached", nil
		}
		return lastGood(entry.err)
	}
	if breaker {
		return lastGood(errors.New("ARI temporarily disabled after an earlier failure"))
	}

	cli, err := rc.acmeClient(now)
	if err != nil {
		rc.trip(now)
		return lastGood(fmt.Errorf("fetching ACME directory: %w", err))
	}
	if cli.Directory().RenewalInfo == "" {
		return lastGood(acme.ErrRenewalInfoNotSupported)
	}

	ri, err := cli.GetRenewalInfo(cert)
	if validRenewalWindow(ri) {
		// Only an unparseable Retry-After returns a window and an error.
		err = nil
	} else if err == nil {
		err = errARIInvalidWindow
	}

	if err != nil && ariErrorTripsBreaker(err) {
		rc.trip(now)
		return lastGood(err)
	}

	next := &ariCacheEntry{until: now.Add(ariFreshFor), info: ri, err: err}
	if entry != nil {
		next.good, next.hasGood = entry.good, entry.hasGood
	}
	if err == nil {
		next.good, next.hasGood = ri, true
		if ri.RetryAfter.After(next.until) {
			next.until = ri.RetryAfter
			if max := now.Add(ariMaxFreshFor); next.until.After(max) {
				next.until = max
			}
		}
	}
	rc.store(id, next, now)
	if err != nil {
		return lastGood(err)
	}
	return ri, "ari", nil
}

// HasRenewalInfo reports whether this checker has received a valid ARI window
// for cert. That proves the checker's CA issued it, so a renewal may name it in
// the order's "replaces" field. It never makes a network request.
func (rc *RenewalChecker) HasRenewalInfo(cert *x509.Certificate) bool {
	if cert == nil || len(cert.AuthorityKeyId) == 0 {
		return false
	}
	id, err := acme.GenerateARICertID(cert)
	if err != nil {
		return false
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	e := rc.cache[id]
	return e != nil && e.hasGood
}

// ariErrorTripsBreaker: transport errors, timeouts and server errors pause ARI
// for a while. A 4xx problem (e.g. 404 for a certificate from another CA) and
// an invalid window are per-certificate answers and only cached for that cert.
func ariErrorTripsBreaker(err error) bool {
	var p acme.Problem
	if errors.As(err, &p) {
		return p.Status >= 500
	}
	return !errors.Is(err, errARIInvalidWindow)
}

func (rc *RenewalChecker) trip(now time.Time) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.breakerUntil = now.Add(ariBreakerDuration)
	rc.client = nil // fetch the directory again after the pause
}

func (rc *RenewalChecker) store(id string, e *ariCacheEntry, now time.Time) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.cache == nil {
		rc.cache = map[string]*ariCacheEntry{}
	}
	if len(rc.cache) >= ariCachePruneSize {
		for k, v := range rc.cache {
			if now.After(v.until) && (!v.hasGood || now.After(v.good.SuggestedWindow.End)) {
				delete(rc.cache, k)
			}
		}
	}
	rc.cache[id] = e
}

func (rc *RenewalChecker) acmeClient(now time.Time) (acme.Client, error) {
	rc.mu.Lock()
	if rc.client != nil && now.Sub(rc.clientAt) < ariClientMaxAge {
		cli := *rc.client
		rc.mu.Unlock()
		return cli, nil
	}
	rc.mu.Unlock()

	timeout := rc.Timeout
	if timeout <= 0 {
		timeout = ariDefaultTimeout
	}
	// ARI GETs are unauthenticated; the client only needs the directory.
	cli, err := acme.NewClient(rc.Directory,
		acme.WithUserAgentSuffix("fleetssl-cpanel/"+AppVersion),
		acme.WithHTTPClient(newARIHTTPClient(timeout)))
	if err != nil {
		return acme.Client{}, err
	}

	rc.mu.Lock()
	rc.client, rc.clientAt = &cli, now
	rc.mu.Unlock()
	return cli, nil
}
