package egress

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/wmqfl861/MRSN861/internal/policy"
)

var testNow = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

const ranked = "lowest measured latency among authorized healthy candidates; tie-break by loss, load and ID"

func candidate(id string, latency float64) Candidate {
	return Candidate{ID: id, Approved: true, Enabled: true, Healthy: true, Reachable: true, LatencyMS: latency, LossPercent: 0.1, LoadPercent: 20, MeasuredAt: testNow, AllowedDestinations: []string{"ai-services"}}
}

// gatewayRequest supplies explicit test grants for every fixture candidate; tests can narrow them.
func gatewayRequest(mode Mode, candidates ...Candidate) Request {
	gateways := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		gateways[c.ID] = true
	}
	return Request{
		Mode:                  mode,
		SourceDevice:          "dev-01",
		Candidates:            candidates,
		GatewayAuthorizations: map[string]map[string]bool{"dev-01": gateways},
		Destination:           "ai-services",
		FailureMode:           FailClosed,
		Now:                   testNow,
	}
}
func TestAutomaticSelectsLowestLatencyAuthorizedCandidate(t *testing.T) {
	a := candidate("hk", 35)
	b := candidate("us", 160)
	c := candidate("my", 5)
	c.Approved = false
	got, err := Select(gatewayRequest(ModeAutomatic, b, a, c))
	if err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestFixedUsesPrimaryThenConfiguredBackup(t *testing.T) {
	p := candidate("hk", 20)
	p.Healthy = false
	b := candidate("us", 160)
	req := gatewayRequest(ModeFixed, p, b)
	req.PrimaryGateway, req.BackupGateways = "hk", []string{"us"}
	got, err := Select(req)
	if err != nil || got.GatewayID != "us" || got.Reason != "configured backup gateway after primary was ineligible" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestGatewayAuthorizationDefaultsToDeny(t *testing.T) {
	for _, mode := range []Mode{ModeFixed, ModeAutomatic, ModePolicy} {
		req := Request{
			Mode:           mode,
			SourceDevice:   "dev-01",
			PrimaryGateway: "hk",
			Candidates:     []Candidate{candidate("hk", 20)},
			Destination:    "ai-services",
			Now:            testNow,
		}
		if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
			t.Errorf("%s: want no route without an explicit grant, got %+v, %v", mode, got, err)
		}
	}
}

func TestGatewayAuthorizationRequiresExactSourceAndGateway(t *testing.T) {
	req := gatewayRequest(ModeAutomatic, candidate("hk", 20))
	req.GatewayAuthorizations = map[string]map[string]bool{
		"dev-01":           {"hk": true},
		"dev-02":           {"other-gateway": true},
		"gateway-aliases":  {"HK": true, "hk ": true},
		"wildcard-gateway": {"*": true},
		"denied":           {"hk": false},
		"*":                {"hk": true},
	}
	if got, err := Select(req); err != nil || got.Path != "EGRESS" || got.GatewayID != "hk" {
		t.Fatalf("want egress via hk for dev-01, got %+v, %v", got, err)
	}
	for _, source := range []string{"dev-02", "DEV-01", "dev-01 ", "gateway-aliases", "wildcard-gateway", "denied"} {
		req.SourceDevice = source
		if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
			t.Errorf("source %q has no grant for hk: got %+v, %v", source, got, err)
		}
	}
}

func TestGatewayAuthorizationRevocationOverridesDwell(t *testing.T) {
	for _, mode := range []Mode{ModeFixed, ModeAutomatic, ModePolicy} {
		req := gatewayRequest(mode, candidate("hk", 10), candidate("my", 200))
		req.PrimaryGateway, req.BackupGateways = "hk", []string{"my"}
		req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-time.Second)
		delete(req.GatewayAuthorizations[req.SourceDevice], "hk")
		if got, err := Select(req); err != nil || got.Path != "EGRESS" || got.GatewayID != "my" {
			t.Errorf("%s: want an immediate switch to the authorized gateway, got %+v, %v", mode, got, err)
		}
	}
}

func TestNoEligibleGatewayFailsClosed(t *testing.T) {
	req := gatewayRequest(ModeAutomatic, candidate("hk", 30))
	req.Destination = "other-service"
	if _, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
}
func TestFailOpenRequiresExplicitPermission(t *testing.T) {
	req := gatewayRequest(ModeAutomatic)
	req.FailureMode, req.DirectAllowed = FailOpen, true
	got, err := Select(req)
	if err != nil || got.Path != "DIRECT" {
		t.Fatalf("%+v %v", got, err)
	}
	req.DirectAllowed = false
	if _, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
}
func TestIPv6DirectRequiresExplicitModeAndPermission(t *testing.T) {
	for _, mode := range []Mode{ModeDirect, ModeFixed, ModeAutomatic, ModePolicy} {
		t.Run(string(mode), func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				ipv6Mode      IPv6Mode
				directAllowed bool
				wantErr       error
			}{
				{"unset", "", true, ErrInvalidRequest},
				{"unknown", "UNRECOGNIZED", true, ErrInvalidRequest},
				{"block", IPv6Block, true, ErrIPv6Blocked},
				{"direct without permission", IPv6Direct, false, ErrIPv6Blocked},
				{"direct with permission", IPv6Direct, true, nil},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req := gatewayRequest(mode)
					if mode == ModeDirect {
						req = Request{Mode: ModeDirect} // DIRECT needs no gateway fields.
					}
					req.IsIPv6, req.IPv6Mode, req.FailureMode, req.DirectAllowed = true, tc.ipv6Mode, FailOpen, tc.directAllowed
					got, err := Select(req)
					if tc.wantErr != nil {
						if !errors.Is(err, tc.wantErr) || got.Path != "" || got.GatewayID != "" {
							t.Fatalf("want no route and %v: got %+v, %v", tc.wantErr, got, err)
						}
					} else if err != nil || got.Path != "DIRECT" || got.GatewayID != "" {
						t.Fatalf("want direct without a gateway: got %+v, %v", got, err)
					}
				})
			}
		})
	}
}

func TestIPv6TunnelCannotUseDirectMode(t *testing.T) {
	req := Request{Mode: ModeDirect, IsIPv6: true, IPv6Mode: IPv6Tunnel, FailureMode: FailOpen, DirectAllowed: true}
	if got, err := Select(req); !errors.Is(err, ErrIPv6Blocked) || got.Path != "" || got.GatewayID != "" {
		t.Fatalf("want TUNNEL blocked in direct-only mode: got %+v, %v", got, err)
	}
}

func TestIPv6TunnelRequiresEligibleGatewayDespiteFailOpen(t *testing.T) {
	for _, mode := range []Mode{ModeFixed, ModeAutomatic, ModePolicy} {
		t.Run(string(mode), func(t *testing.T) {
			req := gatewayRequest(mode, candidate("hk", 30))
			req.PrimaryGateway = "hk"
			req.IsIPv6, req.IPv6Mode, req.FailureMode, req.DirectAllowed = true, IPv6Tunnel, FailOpen, true
			if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
				t.Fatalf("want no route with an IPv4-only gateway: got %+v, %v", got, err)
			}
			req.Candidates[0].SupportsIPv6 = true
			if got, err := Select(req); err != nil || got.Path != "EGRESS" || got.GatewayID != "hk" {
				t.Fatalf("want egress via the IPv6-capable gateway: got %+v, %v", got, err)
			}
			req.GatewayAuthorizations = nil
			if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
				t.Fatalf("want no route without a source-to-gateway grant: got %+v, %v", got, err)
			}
		})
	}
	req := gatewayRequest(ModeAutomatic)
	req.IsIPv6, req.IPv6Mode, req.FailureMode, req.DirectAllowed = true, IPv6Tunnel, FailOpen, true
	if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
		t.Fatalf("want no route with an empty gateway list: got %+v, %v", got, err)
	}
}

func TestIPv6TunnelFromEvaluatedPolicyDoesNotFallBackToDirect(t *testing.T) {
	compiled, err := policy.Compile(policy.Policy{
		Version:          1,
		Default:          policy.Action{Kind: "deny"},
		ApprovedGateways: []string{"gateway-1"},
		Rules: []policy.Rule{{
			ID:            "documentation-prefix",
			Effect:        "allow",
			Scope:         policy.Scope{Kind: "global"},
			Match:         policy.Matcher{Kind: "cidr", Value: "2001:db8::/32"},
			Action:        policy.Action{Kind: "egress", Gateway: "gateway-1", FailureMode: "FAIL_OPEN", IPv6Mode: "TUNNEL"},
			ComplianceRef: "test-approval",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	evaluated, err := compiled.Evaluate(policy.Context{DeviceID: "dev-01"}, policy.Destination{IP: "2001:db8::1"})
	if err != nil || evaluated.Action.Kind != "egress" || evaluated.Action.IPv6Mode != "TUNNEL" || evaluated.Action.FailureMode != "FAIL_OPEN" {
		t.Fatalf("want an egress action with FAIL_OPEN and TUNNEL: got %+v, %v", evaluated, err)
	}
	req := gatewayRequest(ModeFixed, candidate("gateway-1", 30))
	req.PrimaryGateway = evaluated.Action.Gateway
	req.IsIPv6, req.DirectAllowed = true, true
	req.IPv6Mode, req.FailureMode = IPv6Mode(evaluated.Action.IPv6Mode), FailureMode(evaluated.Action.FailureMode)
	if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
		t.Fatalf("want policy tunnel failure without a direct route: got %+v, %v", got, err)
	}
	req.Candidates[0].SupportsIPv6 = true
	if got, err := Select(req); err != nil || got.Path != "EGRESS" || got.GatewayID != "gateway-1" {
		t.Fatalf("want policy tunnel via the IPv6-capable gateway: got %+v, %v", got, err)
	}
}
func TestAutomaticTieBreakIsDeterministic(t *testing.T) {
	a := candidate("b", 20)
	b := candidate("a", 20)
	b.LoadPercent = 10
	got, err := Select(gatewayRequest(ModeAutomatic, a, b))
	if err != nil || got.GatewayID != "a" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestFixedRequiresPrimary(t *testing.T) {
	_, err := Select(gatewayRequest(ModeFixed, candidate("a", 10)))
	if err == nil || !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "requires primary gateway") {
		t.Fatalf("got %v", err)
	}
}
func TestInvalidTelemetryNeverSelected(t *testing.T) {
	bad := candidate("bad", math.NaN())
	good := candidate("good", 40)
	got, err := Select(gatewayRequest(ModeAutomatic, bad, good))
	if err != nil || got.GatewayID != "good" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestNeverMeasuredCandidateIsNotEligible(t *testing.T) {
	measured := candidate("hk-measured", 35)
	unmeasured := candidate("us-never-probed", 0)
	unmeasured.MeasuredAt = time.Time{}
	got, err := Select(gatewayRequest(ModeAutomatic, measured, unmeasured))
	if err != nil || got.GatewayID != "hk-measured" {
		t.Fatalf("a candidate with no measurement at all was preferred over a measured one: %+v %v", got, err)
	}
	if got, err := Select(gatewayRequest(ModeAutomatic, unmeasured)); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("a never-measured candidate was selected: %+v %v", got, err)
	}
}
func TestCandidateNeedsCurrentMeasurement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		measured time.Time
		eligible bool
	}{
		{"measured now", testNow, true},
		{"at the maximum age", testNow.Add(-DefaultMaxMeasurementAge), true},
		{"past the maximum age", testNow.Add(-DefaultMaxMeasurementAge - time.Nanosecond), false},
		{"two minutes ago", testNow.Add(-2 * time.Minute), false},
		{"one nanosecond in the future", testNow.Add(time.Nanosecond), false},
		{"one hour in the future", testNow.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			only := candidate("hk", 20)
			only.MeasuredAt = tc.measured
			got, err := Select(gatewayRequest(ModeAutomatic, only))
			if tc.eligible {
				if err != nil || got.Path != "EGRESS" || got.GatewayID != "hk" {
					t.Fatalf("want egress via hk, got %+v, %v", got, err)
				}
			} else if !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
				t.Fatalf("want no route with an invalid measurement time, got %+v, %v", got, err)
			}
		})
	}
}
func TestMaxMeasurementAgeIsConfigurable(t *testing.T) {
	hk := candidate("hk", 20)
	hk.MeasuredAt = testNow.Add(-30 * time.Second)
	req := gatewayRequest(ModeAutomatic, hk)
	req.MaxMeasurementAge = 10 * time.Second
	if _, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
	req.MaxMeasurementAge = time.Minute
	if got, err := Select(req); err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestFixedModeAlsoRequiresCurrentMeasurement(t *testing.T) {
	primary, backup := candidate("hk", 20), candidate("us", 160)
	primary.MeasuredAt = testNow.Add(-DefaultMaxMeasurementAge - time.Second)
	req := gatewayRequest(ModeFixed, primary, backup)
	req.PrimaryGateway, req.BackupGateways = "hk", []string{"us"}
	got, err := Select(req)
	if err != nil || got.GatewayID != "us" {
		t.Fatalf("a primary whose health is no longer known kept its place: %+v %v", got, err)
	}
	backup.MeasuredAt = time.Time{}
	req.Candidates = []Candidate{primary, backup}
	if _, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
}

// The reviewer's repro: ten evaluations with 0.1 ms of jitter made nine switches.
func TestAutomaticDoesNotFlapOnLatencyNoise(t *testing.T) {
	now, current, since, switches := testNow, "", time.Time{}, 0
	for i := 0; i < 10; i++ {
		a, b := candidate("hk", 40), candidate("my", 40.1)
		if i%2 == 1 {
			a.LatencyMS, b.LatencyMS = 40.1, 40
		}
		a.MeasuredAt, b.MeasuredAt = now, now
		req := gatewayRequest(ModeAutomatic, a, b)
		req.Now, req.CurrentGateway, req.CurrentSince = now, current, since
		got, err := Select(req)
		if err != nil || got.Path != "EGRESS" || got.GatewayID == "" {
			t.Fatalf("evaluation %d: want egress via a gateway, got %+v, %v", i, got, err)
		}
		if i == 0 && got.GatewayID != "hk" {
			t.Fatalf("want initial gateway hk, got %+v", got)
		}
		if current != "" && got.GatewayID != current {
			switches++
		}
		if got.GatewayID != current {
			current, since = got.GatewayID, now
		}
		// Later evaluations outlive the dwell, so hysteresis alone has to hold the gateway.
		now = now.Add(10 * time.Second)
	}
	if switches != 0 {
		t.Fatalf("want zero gateway switches with 0.1 ms of noise, got %d after initial selection", switches)
	}
}
func TestHysteresisRequiresAbsoluteAndRelativeGain(t *testing.T) {
	const kept = "hysteresis: keeping current gateway; challenger my is not at least 20 ms and 20% faster"
	for _, tc := range []struct {
		name          string
		current, best float64
		switches      bool
	}{
		{"20 ms and 20% is enough", 100, 80, true},
		{"60 ms and 50% is enough", 120, 60, true},
		{"19 ms is not enough even at 95%", 20, 1, false},
		{"20 ms is not enough at 4%", 500, 480, false},
		{"19 ms and 19% is not enough", 100, 81, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{ModeAutomatic, ModePolicy} {
				req := gatewayRequest(mode, candidate("hk", tc.current), candidate("my", tc.best))
				req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-5*time.Minute)
				got, err := Select(req)
				want, reason := "hk", kept
				if tc.switches {
					want, reason = "my", ranked
				}
				if err != nil || got.GatewayID != want || got.Reason != reason {
					t.Fatalf("%s: %+v %v", mode, got, err)
				}
			}
		})
	}
}
func TestHysteresisComparesLatencyOnly(t *testing.T) {
	cur, challenger := candidate("hk", 40), candidate("my", 40)
	cur.LossPercent, cur.LoadPercent = 30, 90
	req := gatewayRequest(ModeAutomatic, cur, challenger)
	req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-5*time.Minute)
	got, err := Select(req)
	if err != nil || got.GatewayID != "hk" || !strings.Contains(got.Reason, "hysteresis") {
		t.Fatalf("a challenger that only wins the tie-break displaced the current gateway: %+v %v", got, err)
	}
}
func TestMinimumDwellHoldsCurrentGateway(t *testing.T) {
	for _, tc := range []struct {
		name            string
		current, best   float64
		since           time.Time
		gateway, reason string
	}{
		{"selected 29.999s ago", 120, 60, testNow.Add(-30*time.Second + time.Millisecond), "hk", "minimum dwell"},
		{"selected exactly 30s ago", 120, 60, testNow.Add(-30 * time.Second), "my", ranked},
		// Inside the dwell the dwell is the reason, even when hysteresis would hold as well.
		{"noise inside the dwell", 40.1, 40, testNow.Add(-5 * time.Second), "hk", "minimum dwell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := gatewayRequest(ModeAutomatic, candidate("hk", tc.current), candidate("my", tc.best))
			req.CurrentGateway, req.CurrentSince = "hk", tc.since
			got, err := Select(req)
			if err != nil || got.GatewayID != tc.gateway || !strings.HasPrefix(got.Reason, tc.reason) {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
}
func TestFixedModeMinimumDwellDelaysFailBack(t *testing.T) {
	// The backup is the faster gateway: only the dwell may keep it, never hysteresis.
	primary, backup := candidate("hk", 160), candidate("us", 10)
	for _, tc := range []struct {
		since   time.Time
		gateway string
	}{
		{testNow.Add(-29 * time.Second), "us"},
		{testNow.Add(-31 * time.Second), "hk"},
	} {
		req := gatewayRequest(ModeFixed, primary, backup)
		req.PrimaryGateway, req.BackupGateways = "hk", []string{"us"}
		req.CurrentGateway, req.CurrentSince = "us", tc.since
		if got, err := Select(req); err != nil || got.GatewayID != tc.gateway {
			t.Fatalf("selected %v ago: %+v %v", testNow.Sub(tc.since), got, err)
		}
	}
}
func TestFixedDwellCannotKeepGatewayOutsideCurrentConfiguration(t *testing.T) {
	removed, primary, backup := candidate("removed", 1), candidate("primary", 100), candidate("backup", 200)
	for _, tc := range []struct {
		name        string
		primaryUp   bool
		backupUp    bool
		wantGateway string
	}{
		{"primary eligible", true, true, "primary"},
		{"only backup eligible", false, true, "backup"},
		{"no configured gateway eligible", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, b := primary, backup
			p.Healthy, b.Healthy = tc.primaryUp, tc.backupUp
			req := gatewayRequest(ModeFixed, removed, p, b)
			req.PrimaryGateway, req.BackupGateways = "primary", []string{"backup"}
			req.CurrentGateway, req.CurrentSince = "removed", testNow.Add(-time.Second)
			got, err := Select(req)
			if tc.wantGateway == "" {
				if !errors.Is(err, ErrNoEligibleGateway) || got.Path != "" || got.GatewayID != "" {
					t.Fatalf("want no route, got %+v, %v", got, err)
				}
				return
			}
			if err != nil || got.Path != "EGRESS" || got.GatewayID != tc.wantGateway || !strings.HasPrefix(got.Reason, "current gateway removed is no longer eligible") {
				t.Fatalf("want immediate egress via %s, got %+v, %v", tc.wantGateway, got, err)
			}
		})
	}
}

func TestFixedModeIgnoresLatency(t *testing.T) {
	req := gatewayRequest(ModeFixed, candidate("hk", 500), candidate("us", 10))
	req.PrimaryGateway, req.BackupGateways = "hk", []string{"us"}
	if got, err := Select(req); err != nil || got.GatewayID != "hk" || got.Reason != "configured primary gateway" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestIneligibleCurrentGatewayIsReplacedImmediately(t *testing.T) {
	for _, tc := range []struct {
		name string
		halt func(*Candidate)
	}{
		{"unhealthy", func(c *Candidate) { c.Healthy = false }},
		{"unreachable", func(c *Candidate) { c.Reachable = false }},
		{"approval withdrawn", func(c *Candidate) { c.Approved = false }},
		{"measurement went stale", func(c *Candidate) { c.MeasuredAt = testNow.Add(-2 * time.Minute) }},
		{"measurement future-dated", func(c *Candidate) { c.MeasuredAt = testNow.Add(time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{ModeAutomatic, ModePolicy, ModeFixed} {
				current, other := candidate("hk", 10), candidate("my", 200)
				tc.halt(&current)
				req := gatewayRequest(mode, current, other)
				req.PrimaryGateway, req.BackupGateways = "hk", []string{"my"}
				req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-time.Second)
				got, err := Select(req)
				if err != nil || got.GatewayID != "my" || !strings.Contains(got.Reason, "current gateway hk is no longer eligible") {
					t.Fatalf("%s: the dwell kept an ineligible gateway in use: %+v %v", mode, got, err)
				}
			}
		})
	}
}
func TestCurrentGatewayRemovedFromCandidatesIsReplaced(t *testing.T) {
	req := gatewayRequest(ModeAutomatic, candidate("my", 200))
	req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-time.Second)
	got, err := Select(req)
	if err != nil || got.GatewayID != "my" || !strings.Contains(got.Reason, "current gateway hk is no longer eligible") {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestWithoutCurrentGatewayTheBestCandidateWinsAtOnce(t *testing.T) {
	got, err := Select(gatewayRequest(ModeAutomatic, candidate("hk", 100), candidate("my", 99)))
	if err != nil || got.GatewayID != "my" || got.Reason != ranked {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestStabilityThresholdsAreOverridable(t *testing.T) {
	req := gatewayRequest(ModeAutomatic, candidate("hk", 100), candidate("my", 70))
	req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(-time.Minute)
	req.SwitchMinGainMS = 50
	if got, err := Select(req); err != nil || got.GatewayID != "hk" {
		t.Fatalf("a 30 ms gain met a 50 ms requirement: %+v %v", got, err)
	}
	req.SwitchMinGainMS, req.SwitchMinGainRatio = 0, 0.5
	if got, err := Select(req); err != nil || got.GatewayID != "hk" {
		t.Fatalf("a 30%% gain met a 50%% requirement: %+v %v", got, err)
	}
	req.SwitchMinGainRatio, req.MinDwell = 0, time.Hour
	if got, err := Select(req); err != nil || got.GatewayID != "hk" || !strings.Contains(got.Reason, "minimum dwell") {
		t.Fatalf("%+v %v", got, err)
	}
	req.MinDwell = 0
	if got, err := Select(req); err != nil || got.GatewayID != "my" {
		t.Fatalf("zero thresholds did not restore the defaults: %+v %v", got, err)
	}
}
func TestInvalidStabilityInputIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Request)
	}{
		{"negative maximum measurement age", func(r *Request) { r.MaxMeasurementAge = -time.Second }},
		{"negative minimum dwell", func(r *Request) { r.MinDwell = -time.Second }},
		{"negative switch gain", func(r *Request) { r.SwitchMinGainMS = -1 }},
		{"NaN switch gain", func(r *Request) { r.SwitchMinGainMS = math.NaN() }},
		{"infinite switch gain", func(r *Request) { r.SwitchMinGainMS = math.Inf(1) }},
		{"negative switch ratio", func(r *Request) { r.SwitchMinGainRatio = -0.1 }},
		{"switch ratio above one", func(r *Request) { r.SwitchMinGainRatio = 1.01 }},
		{"NaN switch ratio", func(r *Request) { r.SwitchMinGainRatio = math.NaN() }},
		{"current gateway without selection time", func(r *Request) { r.CurrentGateway = "hk" }},
		{"selection time without current gateway", func(r *Request) { r.CurrentSince = testNow }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := gatewayRequest(ModeAutomatic, candidate("hk", 20))
			tc.change(&req)
			if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
func TestWildcardAllowlistNeverMatches(t *testing.T) {
	for _, allowed := range [][]string{{"*"}, {"*", "ai-services"}, {" * "}} {
		open := candidate("us", 100)
		open.AllowedDestinations = allowed
		req := gatewayRequest(ModeAutomatic, open)
		req.Destination = "anything-at-all"
		if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
			t.Fatalf("allowlist %v admitted an unlisted destination: %+v %v", allowed, got, err)
		}
	}
	explicit := candidate("us", 100)
	explicit.AllowedDestinations = []string{"*", "ai-services"}
	if got, err := Select(gatewayRequest(ModeAutomatic, explicit)); err != nil || got.GatewayID != "us" {
		t.Fatalf("an explicit tag stopped matching: %+v %v", got, err)
	}
}
func TestFixedModeRejectsConfiguredGatewayThatMatchesNoCandidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		primary string
		backups []string
	}{
		{"misspelled primary", "hk-egres-01-TYPO", []string{"us"}},
		{"misspelled backup", "hk-egress-01", []string{"su"}},
		{"blank backup", "hk-egress-01", []string{" "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := gatewayRequest(ModeFixed, candidate("hk-egress-01", 20), candidate("us", 160))
			req.PrimaryGateway, req.BackupGateways = tc.primary, tc.backups
			if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
func TestFixedModeRejectsGatewayConfiguredTwice(t *testing.T) {
	for _, backups := range [][]string{{"hk", "us"}, {"us", "us"}} {
		req := gatewayRequest(ModeFixed, candidate("hk", 20), candidate("us", 160))
		req.PrimaryGateway, req.BackupGateways = "hk", backups
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("backups %v: got %v", backups, err)
		}
	}
}
func TestSelfEgressIsRejected(t *testing.T) {
	self, other := candidate("dev-01", 1), candidate("hk", 200)
	for _, mode := range []Mode{ModeAutomatic, ModePolicy} {
		if got, err := Select(gatewayRequest(mode, self, other)); err != nil || got.GatewayID != "hk" {
			t.Fatalf("%s: a device was selected as its own gateway: %+v %v", mode, got, err)
		}
	}
	if _, err := Select(gatewayRequest(ModeAutomatic, self)); !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
	req := gatewayRequest(ModeAutomatic, self, other)
	req.CurrentGateway, req.CurrentSince = "dev-01", testNow
	if got, err := Select(req); err != nil || got.GatewayID != "hk" || !strings.Contains(got.Reason, "current gateway dev-01 is no longer eligible") {
		t.Fatalf("a loop that is already in use was left in place: %+v %v", got, err)
	}
}
func TestFixedModeRejectsSourceDeviceAsItsOwnGateway(t *testing.T) {
	for _, tc := range []struct {
		name    string
		primary string
		backups []string
	}{
		{"as primary", "dev-01", []string{"us"}},
		{"as backup of a healthy primary", "hk", []string{"dev-01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := gatewayRequest(ModeFixed, candidate("dev-01", 1), candidate("hk", 20), candidate("us", 160))
			req.PrimaryGateway, req.BackupGateways = tc.primary, tc.backups
			if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a device configured as its own gateway was accepted: %v", err)
			}
		})
	}
	// In the candidate list alone the source device is only excluded.
	req := gatewayRequest(ModeFixed, candidate("dev-01", 1), candidate("hk", 20))
	req.PrimaryGateway = "hk"
	if got, err := Select(req); err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestDuplicateCandidateIDIsRejected(t *testing.T) {
	first, second, other := candidate("hk", 10), candidate("hk", 200), candidate("my", 20)
	sick := candidate("hk", 200)
	sick.Healthy = false
	for _, tc := range []struct {
		name       string
		candidates []Candidate
	}{
		{"both eligible", []Candidate{first, other, second}},
		{"one ineligible", []Candidate{first, other, sick}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{ModeAutomatic, ModePolicy, ModeFixed} {
				req := gatewayRequest(mode, tc.candidates...)
				req.PrimaryGateway, req.BackupGateways = "hk", []string{"my"}
				if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("%s: two candidates for one gateway were accepted: %v", mode, err)
				}
			}
		})
	}
	// A blank ID is not a gateway, so repeating one is not a duplicate.
	if got, err := Select(gatewayRequest(ModeAutomatic, candidate("", 1), candidate(" ", 1), candidate("hk", 20))); err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestWildcardAllowlistEntryMatchesNothing(t *testing.T) {
	for _, allowed := range [][]string{{"*"}, {"*", "ai-services"}, {" * "}} {
		if allows(allowed, "*") {
			t.Fatalf("allowlist %v matched destination *", allowed)
		}
	}
	if !allows([]string{"ai-services"}, "ai-services") {
		t.Fatal("an explicit tag stopped matching")
	}
}

// A destination tag is the ID of a destination set, and IDs are exact. Two sets that differ only
// in case are two sets: a gateway that accepts one does not accept the other. The policy compiler
// compares the same IDs exactly when it validates a rule, so a case-insensitive selector here
// would send a rule's traffic to a gateway the compiler rightly refused.
func TestDestinationTagsCompareExactly(t *testing.T) {
	for _, mode := range []Mode{ModeAutomatic, ModePolicy, ModeFixed} {
		gateway := candidate("us", 100)
		req := gatewayRequest(mode, gateway)
		if mode == ModeFixed {
			req.PrimaryGateway = "us"
		}
		for name, tc := range map[string]struct {
			allowed              []string
			destination, wantErr string
		}{
			"a tag in another case":            {[]string{"ai-services"}, "AI-Services", "no eligible gateway"},
			"a padded allowlist entry":         {[]string{" ai-services "}, "ai-services", "no eligible gateway"},
			"an allowlist entry in upper case": {[]string{"AI-Services"}, "ai-services", "no eligible gateway"},
		} {
			req.Candidates[0].AllowedDestinations = tc.allowed
			req.Destination = tc.destination
			if got, err := Select(req); !errors.Is(err, ErrNoEligibleGateway) {
				t.Errorf("%s, %s: want %s, got %+v, %v", mode, name, tc.wantErr, got, err)
			}
		}
	}
	// A padded destination is not an ID at all: it is an invalid request, not a tag that
	// happens to match nothing.
	req := gatewayRequest(ModeAutomatic, candidate("us", 100))
	for _, destination := range []string{" ai-services", "ai-services ", "\tai-services"} {
		req.Destination = destination
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%q: want an invalid request, got %v", destination, err)
		}
	}
}
func TestWildcardDestinationIsRejected(t *testing.T) {
	for _, mode := range []Mode{ModeAutomatic, ModePolicy, ModeFixed} {
		req := gatewayRequest(mode, candidate("hk", 20))
		req.PrimaryGateway, req.Destination = "hk", "*"
		req.Candidates[0].AllowedDestinations = []string{"*"}
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: destination * was accepted: %v", mode, err)
		}
		req.Destination = " * "
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: destination \" * \" was accepted: %v", mode, err)
		}
	}
	// Fail-open must not turn a wildcard destination into direct access.
	req := gatewayRequest(ModeAutomatic)
	req.Destination, req.FailureMode, req.DirectAllowed = "*", FailOpen, true
	if got, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("destination * reached %s through fail-open: %v", got.Path, err)
	}
}
func TestCurrentGatewaySelectionTimeCannotBeAfterNow(t *testing.T) {
	req := gatewayRequest(ModeAutomatic, candidate("hk", 40), candidate("my", 20))
	req.CurrentGateway, req.CurrentSince = "hk", testNow.Add(time.Nanosecond)
	if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
	// Selected exactly now is valid, and inside the dwell.
	req.CurrentSince = testNow
	if got, err := Select(req); err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestRequestErrorsTakePrecedenceOverOutcomes(t *testing.T) {
	// A malformed request is reported as such before the IPv6 outcome.
	req := gatewayRequest(ModeAutomatic, candidate("hk", 20))
	req.IsIPv6, req.IPv6Mode, req.Destination = true, IPv6Block, "*"
	if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
	// The IPv6 outcome comes before the gateway list is examined.
	req.Destination, req.Candidates = "ai-services", []Candidate{candidate("hk", 20), candidate("hk", 30)}
	if _, err := Select(req); !errors.Is(err, ErrIPv6Blocked) {
		t.Fatalf("got %v", err)
	}
	req.IPv6Mode = IPv6Tunnel
	if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
}
func TestGatewayModesRequireSourceDeviceAndNow(t *testing.T) {
	for _, mode := range []Mode{ModeFixed, ModeAutomatic, ModePolicy} {
		req := gatewayRequest(mode, candidate("hk", 20))
		req.SourceDevice = ""
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s without source device: got %v", mode, err)
		}
		req.SourceDevice, req.Now = "dev-01", time.Time{}
		if _, err := Select(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s without now: got %v", mode, err)
		}
	}
	if got, err := Select(Request{Mode: ModeDirect, DirectAllowed: true}); err != nil || got.Path != "DIRECT" {
		t.Fatalf("DIRECT needs neither: %+v %v", got, err)
	}
}
