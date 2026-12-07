package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eggsampler/acme/v3"
)

const day = 24 * time.Hour

// fakeACME is a minimal ACME server: directory, nonces, renewalInfo and newOrder.
type fakeACME struct {
	*httptest.Server
	mu sync.Mutex

	noRenewalInfo bool
	riStatus      int    // renewalInfo status; 0 = 200
	riBody        string // renewalInfo body (200) or problem document
	rejectReplace string // problem type for orders with "replaces"; "" = accept

	dirGets, riGets int
	orders          []map[string]interface{} // decoded newOrder payloads
}

func newFakeACME(t *testing.T) *fakeACME {
	f := &fakeACME{}
	f.Server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeACME) dir() string { return f.URL + "/dir" }

func (f *fakeACME) setWindow(start, end time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.riStatus = 0
	f.riBody = fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
}

func (f *fakeACME) setProblem(status int, typ string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.riStatus = status
	f.riBody = fmt.Sprintf(`{"type":"urn:ietf:params:acme:error:%s","status":%d,"detail":"test"}`, typ, status)
}

func (f *fakeACME) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dirGets, f.riGets
}

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", time.Now().UnixNano()))
	switch {
	case r.URL.Path == "/dir":
		f.dirGets++
		dir := map[string]string{"newNonce": f.URL + "/nonce", "newOrder": f.URL + "/order", "newAccount": f.URL + "/acct"}
		if !f.noRenewalInfo {
			dir["renewalInfo"] = f.URL + "/ri/"
		}
		_ = json.NewEncoder(w).Encode(dir)
	case r.URL.Path == "/nonce":
		w.WriteHeader(http.StatusOK)
	case strings.HasPrefix(r.URL.Path, "/ri/"):
		f.riGets++
		if f.riStatus != 0 && f.riStatus != http.StatusOK {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(f.riStatus)
		}
		_, _ = w.Write([]byte(f.riBody))
	case r.URL.Path == "/order":
		var jws struct{ Payload string }
		_ = json.NewDecoder(r.Body).Decode(&jws)
		raw, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		payload := map[string]interface{}{}
		_ = json.Unmarshal(raw, &payload)
		f.orders = append(f.orders, payload)
		if _, ok := payload["replaces"]; ok && f.rejectReplace != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:%s","status":409,"detail":"rejected"}`, f.rejectReplace)
			return
		}
		w.Header().Set("Location", f.URL+fmt.Sprintf("/order/%d", len(f.orders)))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"pending"}`))
	default:
		http.NotFound(w, r)
	}
}

// testLeaf issues a leaf (with an authority key identifier) from a test CA,
// with the given lifetime of which left remains.
func testLeaf(t *testing.T, lifetime, left time.Duration) *x509.Certificate {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, SubjectKeyId: []byte{1, 2, 3, 4},
		NotBefore: time.Now().Add(-365 * day), NotAfter: time.Now().Add(365 * day), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	notAfter := time.Now().Add(left)
	tmpl := &x509.Certificate{SerialNumber: serial, DNSNames: []string{"example.test"}, NotBefore: notAfter.Add(-lifetime), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.AuthorityKeyId) == 0 {
		t.Fatal("test leaf has no AKI")
	}
	return leaf
}

func TestFallbackRenewalDue(t *testing.T) {
	now := time.Now()
	cert := func(lifetime, left time.Duration) *x509.Certificate {
		return &x509.Certificate{NotBefore: now.Add(left - lifetime), NotAfter: now.Add(left)}
	}
	for _, tc := range []struct {
		name           string
		lifetime, left time.Duration
		countdown      int
		want           bool
	}{
		// a third of 64 days is 21.33 days
		{"64-day cert, 21.5 days left", 64 * day, 21*day + 12*time.Hour, 1, false},
		{"64-day cert, 21.2 days left", 64 * day, 21*day + 5*time.Hour, 1, true},
		// a third of 45 days is 15 days
		{"45-day cert, 15.1 days left", 45 * day, 15*day + 3*time.Hour, 1, false},
		{"45-day cert, 14.9 days left", 45 * day, 15*day - 3*time.Hour, 1, true},
		// the old countdown rule still applies on its own
		{"one-year cert, 33 days left", 365 * day, 33 * day, 32, false},
		{"one-year cert, 31 days left", 365 * day, 31 * day, 32, true},
		{"one-year cert, 100 days left: no third rule for long certs", 365 * day, 100 * day, 32, false},
		{"45-day cert, 31 days left, countdown 32", 45 * day, 31 * day, 32, true},
		// loop guard: a countdown longer than the lifetime becomes half the lifetime
		{"45-day cert, countdown 60, 23 days left", 45 * day, 23 * day, 60, false},
		{"45-day cert, countdown 60, 22 days left", 45 * day, 22 * day, 60, true},
		{"expired", 90 * day, -time.Hour, 32, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, why := FallbackRenewalDue(cert(tc.lifetime, tc.left), now, tc.countdown); got != tc.want {
				t.Fatalf("due=%v (%s) want=%v", got, why, tc.want)
			}
		})
	}
}

func TestARIRenewAtIsDeterministicAndInWindow(t *testing.T) {
	leaf := testLeaf(t, 90*day, 60*day)
	var ri acme.RenewalInfo
	ri.SuggestedWindow.Start = time.Now().Add(10 * day)
	ri.SuggestedWindow.End = time.Now().Add(12 * day)
	a, b := ARIRenewAt(leaf, ri), ARIRenewAt(leaf, ri)
	if !a.Equal(b) {
		t.Fatalf("not deterministic: %v vs %v", a, b)
	}
	if a.Before(ri.SuggestedWindow.Start) || a.After(ri.SuggestedWindow.End) {
		t.Fatalf("renew-at %v outside window", a)
	}
}

func TestARIRenewAtStaysBeforeFloor(t *testing.T) {
	// A Let's Encrypt-like window centred on the floor (a third of the lifetime left).
	var ri acme.RenewalInfo
	for i := 0; i < 20; i++ {
		l := testLeaf(t, 90*day, 40*day)
		floor := l.NotAfter.Add(-30 * day)
		ri.SuggestedWindow.Start, ri.SuggestedWindow.End = floor.Add(-day), floor.Add(day)
		if at := ARIRenewAt(l, ri); at.Before(ri.SuggestedWindow.Start) || at.After(floor) {
			t.Fatalf("renew-at %v outside [%v, %v]", at, ri.SuggestedWindow.Start, floor)
		}
	}
}

func TestDecideWithARIWindowCoveringNow(t *testing.T) {
	leaf := testLeaf(t, 90*day, 30*day)
	var ri acme.RenewalInfo
	ri.SuggestedWindow.Start = time.Now().Add(-2 * day)
	ri.SuggestedWindow.End = time.Now().Add(3 * day)
	renewAt := ARIRenewAt(leaf, ri)
	// The window covers both points in time; only the chosen point matters.
	if d := DecideWithARI(leaf, ri, renewAt.Add(-13*time.Hour), 12*time.Hour); d.Renew {
		t.Fatalf("renewed 13h before the chosen point: %+v", d)
	}
	if d := DecideWithARI(leaf, ri, renewAt.Add(-11*time.Hour), 12*time.Hour); !d.Renew {
		t.Fatalf("not renewed 11h before the chosen point: %+v", d)
	}
	if d := DecideWithARI(leaf, ri, renewAt.Add(time.Minute), 12*time.Hour); !d.Renew {
		t.Fatalf("not renewed after the chosen point: %+v", d)
	}
}

func TestRenewalCheckerDecide(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name        string
		setup       func(f *fakeACME)
		left        time.Duration // of a 90-day cert
		wantRenew   bool
		wantSource  string
		wantRIGets  int
		wantDirGets int
	}{
		{"window in the past", func(f *fakeACME) { f.setWindow(now.Add(-2*day), now.Add(-day)) }, 60 * day, true, "ari", 1, 1},
		{"window in the future", func(f *fakeACME) { f.setWindow(now.Add(10*day), now.Add(12*day)) }, 60 * day, false, "ari", 1, 1},
		{"window just around now", func(f *fakeACME) { f.setWindow(now.Add(-time.Hour), now.Add(time.Hour)) }, 60 * day, true, "ari", 1, 1},
		// ARI wins over the countdown (31 days left < 32): the floor (30 days) is not reached
		{"ARI defers past the countdown", func(f *fakeACME) { f.setWindow(now.Add(10*day), now.Add(12*day)) }, 31 * day, false, "ari", 1, 1},
		{"server error falls back", func(f *fakeACME) { f.setProblem(500, "serverInternal") }, 60 * day, false, "fallback", 1, 1},
		{"server error falls back, countdown applies", func(f *fakeACME) { f.setProblem(500, "serverInternal") }, 31 * day, true, "fallback", 1, 1},
		{"unknown certificate falls back", func(f *fakeACME) { f.setProblem(404, "malformed") }, 60 * day, false, "fallback", 1, 1},
		{"no renewalInfo in directory", func(f *fakeACME) { f.noRenewalInfo = true }, 31 * day, true, "fallback", 0, 1},
		{"empty window falls back", func(f *fakeACME) { f.riBody = `{}` }, 60 * day, false, "fallback", 1, 1},
		{"end before start falls back", func(f *fakeACME) { f.setWindow(now.Add(day), now.Add(-day)) }, 60 * day, false, "fallback", 1, 1},
		{"floor needs no network", func(f *fakeACME) { f.setWindow(now.Add(10*day), now.Add(12*day)) }, 20 * day, true, "floor", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeACME(t)
			tc.setup(f)
			rc := NewRenewalChecker(f.dir())
			rc.Now = func() time.Time { return now }
			d := rc.Decide(testLeaf(t, 90*day, tc.left), 32, 12*time.Hour)
			if d.Renew != tc.wantRenew || d.Source != tc.wantSource {
				t.Fatalf("decision=%+v want renew=%v source=%s", d, tc.wantRenew, tc.wantSource)
			}
			if dirs, ris := f.counts(); dirs != tc.wantDirGets || ris != tc.wantRIGets {
				t.Fatalf("directory GETs=%d renewalInfo GETs=%d, want %d/%d", dirs, ris, tc.wantDirGets, tc.wantRIGets)
			}
		})
	}
}

func TestRenewalCheckerCachesAndBreaker(t *testing.T) {
	now := time.Now()
	clock := now
	f := newFakeACME(t)
	rc := NewRenewalChecker(f.dir())
	rc.Now = func() time.Time { return clock }
	a, b := testLeaf(t, 90*day, 60*day), testLeaf(t, 90*day, 60*day)

	// Cache hit: one directory fetch and one renewalInfo GET for two decisions.
	f.setWindow(now.Add(10*day), now.Add(12*day))
	rc.Decide(a, 32, 12*time.Hour)
	if d := rc.Decide(a, 32, 12*time.Hour); d.Source != "ari-cached" || d.Renew {
		t.Fatalf("second decision=%+v", d)
	}
	if dirs, ris := f.counts(); dirs != 1 || ris != 1 {
		t.Fatalf("GETs dir=%d ri=%d, want 1/1", dirs, ris)
	}

	// A 404 is cached for that certificate and does not stop ARI for others.
	f.setProblem(404, "malformed")
	rc.Decide(b, 32, 12*time.Hour)
	rc.Decide(b, 32, 12*time.Hour)
	if _, ris := f.counts(); ris != 2 {
		t.Fatalf("renewalInfo GETs=%d, want 2 (404 cached)", ris)
	}

	// After the cache expires, a server error keeps the last good window ...
	clock = now.Add(2 * time.Hour)
	f.setProblem(500, "serverInternal")
	if d := rc.Decide(a, 32, 12*time.Hour); d.Source != "ari-cached" || d.Renew {
		t.Fatalf("decision on error with good window=%+v", d)
	}
	// ... and trips the breaker: no further requests for a while.
	_, before := f.counts()
	c := testLeaf(t, 90*day, 60*day)
	if d := rc.Decide(c, 32, 12*time.Hour); d.Source != "fallback" {
		t.Fatalf("decision with breaker=%+v", d)
	}
	if _, after := f.counts(); after != before {
		t.Fatalf("breaker did not stop requests: %d -> %d", before, after)
	}
	// After the breaker pause, the directory is fetched again.
	clock = now.Add(3 * time.Hour)
	f.setWindow(now.Add(-2*day), now.Add(-day))
	if d := rc.Decide(c, 32, 12*time.Hour); d.Source != "ari" || !d.Renew {
		t.Fatalf("decision after breaker=%+v", d)
	}
	if dirs, _ := f.counts(); dirs != 2 {
		t.Fatalf("directory GETs=%d, want 2", dirs)
	}
}

func TestRenewalCheckerTimeout(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dir" {
			fmt.Fprintf(w, `{"newNonce":"%[1]s/nonce","newOrder":"%[1]s/order","renewalInfo":"%[1]s/ri/"}`, "http://"+r.Host)
			return
		}
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	defer close(release)

	rc := NewRenewalChecker(slow.URL + "/dir")
	rc.Timeout = 100 * time.Millisecond
	began := time.Now()
	d := rc.Decide(testLeaf(t, 90*day, 31*day), 32, 12*time.Hour)
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("ARI timeout not applied, took %v", took)
	}
	if d.Source != "fallback" || !d.Renew {
		t.Fatalf("decision=%+v", d)
	}
	rc.mu.Lock()
	tripped := rc.breakerUntil.After(time.Now())
	rc.mu.Unlock()
	if !tripped {
		t.Fatal("timeout did not trip the breaker")
	}
	if acmeHTTPClient.Timeout != 60*time.Second {
		t.Fatalf("issuance client timeout changed to %v", acmeHTTPClient.Timeout)
	}
}

func TestRenewalCheckerDisabled(t *testing.T) {
	rc := NewRenewalChecker("")
	if d := rc.Decide(testLeaf(t, 90*day, 60*day), 32, 12*time.Hour); d.Renew || d.Source != "fallback" {
		t.Fatalf("decision=%+v", d)
	}
	if d := rc.Decide(nil, 32, 12*time.Hour); !d.Renew {
		t.Fatalf("nil certificate must be due: %+v", d)
	}
}

// An ARI window that has ended (e.g. the CA asking for early renewal before a
// revocation) must still mean "renew now" when the next ARI request fails.
func TestRenewalCheckerKeepsEndedWindowOnError(t *testing.T) {
	now := time.Now()
	clock := now
	f := newFakeACME(t)
	rc := NewRenewalChecker(f.dir())
	rc.Now = func() time.Time { return clock }
	cert := testLeaf(t, 90*day, 60*day)

	f.setWindow(now.Add(2*time.Hour), now.Add(3*time.Hour))
	if d := rc.Decide(cert, 32, 12*time.Hour); d.Source != "ari" {
		t.Fatalf("first decision=%+v", d)
	}
	// The cache has expired and the window has ended; ARI now fails.
	clock = now.Add(4 * time.Hour)
	f.setProblem(500, "serverInternal")
	if d := rc.Decide(cert, 32, 12*time.Hour); !d.Renew || d.Source != "ari-cached" {
		t.Fatalf("decision with ended window and failing ARI=%+v, want renew from ari-cached", d)
	}
}

func TestRenewalCheckerHasRenewalInfo(t *testing.T) {
	now := time.Now()
	f := newFakeACME(t)
	rc := NewRenewalChecker(f.dir())
	known, other := testLeaf(t, 90*day, 60*day), testLeaf(t, 90*day, 60*day)

	if rc.HasRenewalInfo(known) || rc.HasRenewalInfo(nil) {
		t.Fatal("HasRenewalInfo before any ARI answer")
	}
	f.setWindow(now.Add(10*day), now.Add(12*day))
	rc.Decide(known, 32, 12*time.Hour)
	f.setProblem(404, "malformed")
	rc.Decide(other, 32, 12*time.Hour)

	_, before := f.counts()
	if !rc.HasRenewalInfo(known) {
		t.Fatal("HasRenewalInfo=false for a certificate with an ARI window")
	}
	if rc.HasRenewalInfo(other) {
		t.Fatal("HasRenewalInfo=true for a certificate the CA does not know (404)")
	}
	if _, after := f.counts(); after != before {
		t.Fatalf("HasRenewalInfo made %d requests, want none", after-before)
	}
}
