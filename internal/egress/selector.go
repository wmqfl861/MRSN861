package egress

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

var (
	ErrInvalidRequest    = errors.New("invalid egress selection request")
	ErrNoEligibleGateway = errors.New("no eligible egress gateway")
	ErrIPv6Blocked       = errors.New("IPv6 is blocked by the selected egress policy")
)

type Mode string

const (
	ModeDirect    Mode = "DIRECT"
	ModeFixed     Mode = "FIXED"
	ModeAutomatic Mode = "AUTOMATIC"
	ModePolicy    Mode = "POLICY"
)

type FailureMode string

const (
	FailClosed FailureMode = "FAIL_CLOSED"
	FailOpen   FailureMode = "FAIL_OPEN"
)

type IPv6Mode string

const (
	IPv6Block  IPv6Mode = "BLOCK"
	IPv6Tunnel IPv6Mode = "TUNNEL"
	IPv6Direct IPv6Mode = "DIRECT"
)

type Candidate struct {
	ID                  string
	Approved            bool
	Enabled             bool
	Healthy             bool
	Reachable           bool
	SupportsIPv6        bool
	LatencyMS           float64
	LossPercent         float64
	LoadPercent         float64
	AllowedDestinations []string
}
type Request struct {
	Mode           Mode
	PrimaryGateway string
	BackupGateways []string
	Candidates     []Candidate
	Destination    string
	IsIPv6         bool
	IPv6Mode       IPv6Mode
	FailureMode    FailureMode
	DirectAllowed  bool
	MaxLatencyMS   float64
	MaxLossPercent float64
}
type Decision struct {
	Path       string `json:"path"`
	GatewayID  string `json:"gateway_id,omitempty"`
	Reason     string `json:"reason"`
	Considered int    `json:"considered"`
}

func Select(req Request) (Decision, error) {
	if req.FailureMode == "" {
		req.FailureMode = FailClosed
	}
	if req.FailureMode != FailClosed && req.FailureMode != FailOpen {
		return Decision{}, fmt.Errorf("%w: invalid failure mode", ErrInvalidRequest)
	}
	if invalidMetric(req.MaxLatencyMS) || req.MaxLatencyMS < 0 || invalidMetric(req.MaxLossPercent) || req.MaxLossPercent < 0 || req.MaxLossPercent > 100 {
		return Decision{}, fmt.Errorf("%w: invalid quality threshold", ErrInvalidRequest)
	}
	switch req.Mode {
	case ModeDirect:
		if !req.DirectAllowed {
			return Decision{}, ErrNoEligibleGateway
		}
		return Decision{Path: "DIRECT", Reason: "direct mode explicitly selected"}, nil
	case ModeFixed, ModeAutomatic, ModePolicy:
	default:
		return Decision{}, fmt.Errorf("%w: unknown mode %q", ErrInvalidRequest, req.Mode)
	}
	if strings.TrimSpace(req.Destination) == "" {
		return Decision{}, fmt.Errorf("%w: destination tag is required", ErrInvalidRequest)
	}
	if req.IsIPv6 {
		switch req.IPv6Mode {
		case IPv6Block:
			return Decision{}, ErrIPv6Blocked
		case IPv6Direct:
			if !req.DirectAllowed {
				return Decision{}, ErrIPv6Blocked
			}
			return Decision{Path: "DIRECT", Reason: "IPv6 direct explicitly selected"}, nil
		case IPv6Tunnel:
		default:
			return Decision{}, fmt.Errorf("%w: IPv6 mode must be explicitly BLOCK, TUNNEL or DIRECT", ErrInvalidRequest)
		}
	}
	eligible := make([]Candidate, 0, len(req.Candidates))
	for _, c := range req.Candidates {
		if !c.Approved || !c.Enabled || !c.Healthy || !c.Reachable || strings.TrimSpace(c.ID) == "" {
			continue
		}
		// Telemetry is untrusted input. Invalid values are excluded, never ranked.
		if invalidMetric(c.LatencyMS) || c.LatencyMS < 0 || invalidMetric(c.LossPercent) || c.LossPercent < 0 || c.LossPercent > 100 || invalidMetric(c.LoadPercent) || c.LoadPercent < 0 || c.LoadPercent > 100 {
			continue
		}
		if !allows(c.AllowedDestinations, req.Destination) {
			continue
		}
		if req.IsIPv6 && !c.SupportsIPv6 {
			continue
		}
		if req.MaxLatencyMS > 0 && c.LatencyMS > req.MaxLatencyMS {
			continue
		}
		if req.MaxLossPercent > 0 && c.LossPercent > req.MaxLossPercent {
			continue
		}
		eligible = append(eligible, c)
	}
	if req.Mode == ModeFixed {
		if strings.TrimSpace(req.PrimaryGateway) == "" {
			return Decision{}, fmt.Errorf("%w: fixed mode requires primary gateway", ErrInvalidRequest)
		}
		order := append([]string{req.PrimaryGateway}, req.BackupGateways...)
		for _, id := range order {
			for _, c := range eligible {
				if c.ID == id {
					return Decision{Path: "EGRESS", GatewayID: id, Reason: fixedReason(id, req.PrimaryGateway), Considered: len(eligible)}, nil
				}
			}
		}
	} else {
		sort.Slice(eligible, func(i, j int) bool {
			a, b := eligible[i], eligible[j]
			if a.LatencyMS != b.LatencyMS {
				return a.LatencyMS < b.LatencyMS
			}
			if a.LossPercent != b.LossPercent {
				return a.LossPercent < b.LossPercent
			}
			if a.LoadPercent != b.LoadPercent {
				return a.LoadPercent < b.LoadPercent
			}
			return a.ID < b.ID
		})
		if len(eligible) > 0 {
			return Decision{Path: "EGRESS", GatewayID: eligible[0].ID, Reason: "lowest measured latency among authorized healthy candidates; tie-break by loss, load and ID", Considered: len(eligible)}, nil
		}
	}
	if req.FailureMode == FailOpen && req.DirectAllowed {
		return Decision{Path: "DIRECT", Reason: "fail-open explicitly permitted because no eligible egress remains", Considered: len(eligible)}, nil
	}
	return Decision{}, ErrNoEligibleGateway
}
func invalidMetric(v float64) bool { return math.IsNaN(v) || math.IsInf(v, 0) }
func allows(allowed []string, destination string) bool {
	for _, v := range allowed {
		if v == "*" || strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(destination)) {
			return true
		}
	}
	return false
}
func fixedReason(selected, primary string) string {
	if selected == primary {
		return "configured primary gateway"
	}
	return "configured backup gateway after primary was ineligible"
}
