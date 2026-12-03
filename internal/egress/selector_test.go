package egress

import (
	"errors"
	"math"
	"testing"
)

func candidate(id string, latency float64) Candidate {
	return Candidate{ID: id, Approved: true, Enabled: true, Healthy: true, Reachable: true, LatencyMS: latency, LossPercent: 0.1, LoadPercent: 20, AllowedDestinations: []string{"ai-services"}}
}
func TestAutomaticSelectsLowestLatencyAuthorizedCandidate(t *testing.T) {
	a := candidate("hk", 35)
	b := candidate("us", 160)
	c := candidate("my", 75)
	c.Approved = false
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{b, a, c}, Destination: "ai-services", FailureMode: FailClosed})
	if err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestFixedUsesPrimaryThenConfiguredBackup(t *testing.T) {
	p := candidate("hk", 20)
	p.Healthy = false
	b := candidate("us", 160)
	got, err := Select(Request{Mode: ModeFixed, PrimaryGateway: "hk", BackupGateways: []string{"us"}, Candidates: []Candidate{p, b}, Destination: "ai-services"})
	if err != nil || got.GatewayID != "us" || got.Reason != "configured backup gateway after primary was ineligible" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestNoEligibleGatewayFailsClosed(t *testing.T) {
	_, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{candidate("hk", 30)}, Destination: "other-service", FailureMode: FailClosed})
	if !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
}
func TestFailOpenRequiresExplicitPermission(t *testing.T) {
	got, err := Select(Request{Mode: ModeAutomatic, Destination: "ai-services", FailureMode: FailOpen, DirectAllowed: true})
	if err != nil || got.Path != "DIRECT" {
		t.Fatalf("%+v %v", got, err)
	}
	_, err = Select(Request{Mode: ModeAutomatic, Destination: "ai-services", FailureMode: FailOpen, DirectAllowed: false})
	if !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
}
func TestIPv6RequiresExplicitModeAndGatewaySupport(t *testing.T) {
	c := candidate("hk", 30)
	_, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{c}, Destination: "ai-services", IsIPv6: true, IPv6Mode: IPv6Tunnel, FailureMode: FailClosed})
	if !errors.Is(err, ErrNoEligibleGateway) {
		t.Fatalf("got %v", err)
	}
	c.SupportsIPv6 = true
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{c}, Destination: "ai-services", IsIPv6: true, IPv6Mode: IPv6Tunnel})
	if err != nil || got.GatewayID != "hk" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestIPv6BlockCannotFailOpen(t *testing.T) {
	_, err := Select(Request{Mode: ModeAutomatic, Destination: "ai-services", IsIPv6: true, IPv6Mode: IPv6Block, FailureMode: FailOpen, DirectAllowed: true})
	if !errors.Is(err, ErrIPv6Blocked) {
		t.Fatalf("got %v", err)
	}
}
func TestAutomaticTieBreakIsDeterministic(t *testing.T) {
	a := candidate("b", 20)
	b := candidate("a", 20)
	b.LoadPercent = 10
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{a, b}, Destination: "ai-services"})
	if err != nil || got.GatewayID != "a" {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestFixedRequiresPrimary(t *testing.T) {
	_, err := Select(Request{Mode: ModeFixed, Candidates: []Candidate{candidate("a", 10)}, Destination: "ai-services"})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
}
func TestInvalidTelemetryNeverSelected(t *testing.T) {
	bad := candidate("bad", math.NaN())
	good := candidate("good", 40)
	got, err := Select(Request{Mode: ModeAutomatic, Candidates: []Candidate{bad, good}, Destination: "ai-services"})
	if err != nil || got.GatewayID != "good" {
		t.Fatalf("%+v %v", got, err)
	}
}
