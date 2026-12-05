package egress

import "testing"

// A candidate whose telemetry was never filled in has LatencyMS == 0 and ranks first.
func TestReview_UnmeasuredCandidateWinsAutomaticSelection(t *testing.T) {
	measured := candidate("hk-measured", 35)
	unmeasured := Candidate{ID: "us-never-probed", Approved: true, Enabled: true, Healthy: true, Reachable: true, AllowedDestinations: []string{"ai-services"}}
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{measured, unmeasured}, Destination: "ai-services"})
	t.Logf("selected=%s reason=%q err=%v", got.GatewayID, got.Reason, err)
	if got.GatewayID != "hk-measured" {
		t.Errorf("a candidate with no measurement at all was preferred over a measured one")
	}
}

// ROUTING-AND-EGRESS.md §7 requires hysteresis and minimum dwell.
func TestReview_SelectionFlapsOnNoise(t *testing.T) {
	flips, last := 0, ""
	for i := 0; i < 10; i++ {
		a, b := candidate("hk", 40.0), candidate("my", 40.1)
		if i%2 == 1 {
			a.LatencyMS, b.LatencyMS = 40.1, 40.0
		}
		got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{a, b}, Destination: "ai-services"})
		if err != nil {
			t.Fatal(err)
		}
		if last != "" && got.GatewayID != last {
			flips++
		}
		last = got.GatewayID
	}
	t.Logf("10 evaluations with 0.1 ms of noise -> %d gateway switches", flips)
	if flips > 1 {
		t.Errorf("selector switches gateway on every 0.1 ms change; no hysteresis or dwell")
	}
}

func TestReview_FixedModeTypoInPrimaryIsSilent(t *testing.T) {
	got, err := Select(Request{Mode: ModeFixed, PrimaryGateway: "hk-egres-01-TYPO", BackupGateways: []string{"us"}, Candidates: []Candidate{candidate("hk-egress-01", 20), candidate("us", 160)}, Destination: "ai-services"})
	t.Logf("selected=%s reason=%q err=%v", got.GatewayID, got.Reason, err)
	if err == nil {
		t.Errorf("a primary gateway ID that matches no candidate is treated as 'primary was ineligible'")
	}
}

func TestReview_WildcardAllowlistAcceptsAnyDestination(t *testing.T) {
	open := candidate("us", 100)
	open.AllowedDestinations = []string{"*"}
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{open}, Destination: "anything-at-all"})
	t.Logf("destination tag 'anything-at-all' -> %s err=%v", got.GatewayID, err)
	if err == nil {
		t.Errorf("AllowedDestinations=[\"*\"] turns the gateway into an unrestricted egress for the source")
	}
}

func TestReview_SelfEgressCannotBeDetected(t *testing.T) {
	// Request carries no source device, so source == gateway cannot be rejected here.
	got, err := Select(Request{Mode: ModeFixed, PrimaryGateway: "hk-egress-01", Candidates: []Candidate{candidate("hk-egress-01", 1)}, Destination: "ai-services"})
	t.Logf("no source field in Request; selected=%s err=%v", got.GatewayID, err)
}
