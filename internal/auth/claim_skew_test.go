package auth_test

import (
	"strings"
	"testing"
	"time"

	"jailops.net/jailops/internal/auth"
	"jailops.net/jailops/sdk/api"
)

// The clocks of a hub and a host may differ by up to ClaimSkew in either direction: a host without ntpd drifts by
// seconds, and a claim is useless without the hub's key anyway. Beyond that the refusal names the clocks, not the claim.
func TestRequestorClaimToleratesClockSkew(t *testing.T) {
	cert, leaf := hubCert(t)
	for _, tc := range []struct {
		hubAhead time.Duration
		ok       bool
	}{
		{0, true}, {6 * time.Second, true}, {55 * time.Second, true}, {-55 * time.Second, true},
		{65 * time.Second, false}, {-95 * time.Second, false},
	} {
		hubNow := time.Now()
		h, err := auth.SignRequestor(cert, auth.RequestorClaim{Name: "alice", Kind: "user", Role: api.PermAdmin, Global: true,
			IssuedAt: hubNow.Unix(), Expires: hubNow.Add(30 * time.Second).Unix(), Audience: "host-1", Method: "GET", Path: "/api/v1/jails"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = auth.VerifyRequestor(leaf, h, auth.RequestorExpect{Audience: "host-1", Method: "GET", Path: "/api/v1/jails", Now: hubNow.Add(-tc.hubAhead)})
		if tc.ok {
			if err != nil {
				t.Fatalf("hub %v ahead: %v", tc.hubAhead, err)
			}
			continue
		}
		var ae *api.Error
		if !auth.IsClockSkew(err) || !asAPI(err, &ae) || ae.Code != api.CodeUnauthorized || !strings.Contains(ae.Message, "clock") ||
			ae.Detail["host_time"] == "" || ae.Detail["claim_issued_at"] == "" {
			t.Fatalf("hub %v ahead: the refusal does not name the clocks: %#v", tc.hubAhead, err)
		}
	}
}

func asAPI(err error, out **api.Error) bool {
	ae, ok := err.(*api.Error)
	*out = ae
	return ok
}
