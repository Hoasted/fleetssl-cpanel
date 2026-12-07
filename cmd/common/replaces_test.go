package common

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/eggsampler/acme/v3"
)

func fakeAccount(t *testing.T, f *fakeACME) (acme.Client, acme.Account) {
	t.Helper()
	cli, err := NewAcmeClient(f.dir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cli, acme.Account{URL: f.URL + "/acct/1", PrivateKey: key}
}

func TestNewOrderReplacement(t *testing.T) {
	ids := []acme.Identifier{{Type: "dns", Value: "example.test"}}
	for _, tc := range []struct {
		name         string
		reject       string
		withOld      bool
		wantOrders   int
		wantReplaces []bool
		wantErr      bool
	}{
		{"first issuance", "", false, 1, []bool{false}, false},
		{"replacement accepted", "", true, 1, []bool{true}, false},
		{"already replaced: retry once as normal order", "alreadyReplaced", true, 2, []bool{true, false}, false},
		{"conflict: retry once as normal order", "conflict", true, 2, []bool{true, false}, false},
		{"unrecognised rejection: retry once", "malformed", true, 2, []bool{true, false}, false},
		{"rate limited: no retry", "rateLimited", true, 1, []bool{true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeACME(t)
			f.rejectReplace = tc.reject
			cli, account := fakeAccount(t, f)
			var old = testLeaf(t, 90*day, 30*day)
			if !tc.withOld {
				old = nil
			}
			order, err := newOrder(cli, account, ids, old)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantErr && order.URL == "" {
				t.Fatal("order has no URL")
			}
			if len(f.orders) != tc.wantOrders {
				t.Fatalf("newOrder POSTs=%d want=%d", len(f.orders), tc.wantOrders)
			}
			for i, want := range tc.wantReplaces {
				if _, got := f.orders[i]["replaces"]; got != want {
					t.Fatalf("order %d replaces=%v want=%v", i, got, want)
				}
			}
		})
	}
}

func TestReplacementCandidate(t *testing.T) {
	now := time.Now()
	old := testLeaf(t, 90*day, 30*day)
	for _, tc := range []struct {
		name  string
		setup func(f *fakeACME)
		req   CertificateRequest
		want  bool
	}{
		{"same CA", func(f *fakeACME) { f.setWindow(now.Add(day), now.Add(2*day)) }, CertificateRequest{ReplacesCert: old}, true},
		{"first issuance", func(f *fakeACME) { f.setWindow(now.Add(day), now.Add(2*day)) }, CertificateRequest{}, false},
		{"dry-run never replaces", func(f *fakeACME) { f.setWindow(now.Add(day), now.Add(2*day)) }, CertificateRequest{ReplacesCert: old, DryRun: true}, false},
		{"no renewalInfo", func(f *fakeACME) { f.noRenewalInfo = true }, CertificateRequest{ReplacesCert: old}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeACME(t)
			tc.setup(f)
			cli, _ := fakeAccount(t, f)
			_, risBefore := f.counts()
			if got := replacementCandidate(cli, tc.req) != nil; got != tc.want {
				t.Fatalf("replaces=%v want=%v", got, tc.want)
			}
			if _, ris := f.counts(); ris != risBefore {
				t.Fatalf("replacementCandidate made %d renewalInfo requests, want none", ris-risBefore)
			}
		})
	}
}

func TestShouldRetryWithoutReplaces(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"renewalInfo not supported", acme.ErrRenewalInfoNotSupported, true},
		{"already replaced", acme.Problem{Type: "urn:ietf:params:acme:error:alreadyReplaced", Status: 409}, true},
		{"malformed replaces", acme.Problem{Type: "urn:ietf:params:acme:error:malformed", Status: 400, Detail: "invalid replaces"}, true},
		{"rate limited", acme.Problem{Type: "urn:ietf:params:acme:error:rateLimited", Status: 429}, false},
		{"wrapped problem", fmt.Errorf("x: %w", acme.Problem{Type: "urn:ietf:params:acme:error:conflict", Status: 409}), true},
		{"network error", errors.New("acme: error sending request: dial tcp: connection refused"), false},
		{"plain text conflict", errors.New("409 Conflict"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetryWithoutReplaces(tc.err); got != tc.want {
				t.Fatalf("retry=%v want=%v", got, tc.want)
			}
		})
	}
}
