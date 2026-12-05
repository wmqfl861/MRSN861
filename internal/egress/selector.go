package egress

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// Zero stability fields in Request select these defaults (ROUTING-AND-EGRESS.md §7).
const (
	DefaultMaxMeasurementAge  = time.Minute
	DefaultMinDwell           = 30 * time.Second
	DefaultSwitchMinGainMS    = 20.0
	DefaultSwitchMinGainRatio = 0.20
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
	MeasuredAt          time.Time
	AllowedDestinations []string
}
type Request struct {
	Mode           Mode
	SourceDevice   string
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

	// GatewayAuthorizations is a trusted authorization snapshot, keyed by exact source and then gateway ID.
	// Only an explicit true entry authorizes a pair; a nil map, missing entry or false denies it.
	GatewayAuthorizations map[string]map[string]bool

	// Now is the caller's clock. CurrentGateway is the gateway in use and CurrentSince when it was selected; both are empty when there is none.
	// The thresholds below default when zero.
	Now                time.Time
	CurrentGateway     string
	CurrentSince       time.Time
	MaxMeasurementAge  time.Duration
	MinDwell           time.Duration
	SwitchMinGainMS    float64
	SwitchMinGainRatio float64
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
	if invalidMetric(req.SwitchMinGainMS) || req.SwitchMinGainMS < 0 || invalidMetric(req.SwitchMinGainRatio) || req.SwitchMinGainRatio < 0 || req.SwitchMinGainRatio > 1 || req.MaxMeasurementAge < 0 || req.MinDwell < 0 {
		return Decision{}, fmt.Errorf("%w: invalid stability threshold", ErrInvalidRequest)
	}
	if req.MaxMeasurementAge == 0 {
		req.MaxMeasurementAge = DefaultMaxMeasurementAge
	}
	if req.MinDwell == 0 {
		req.MinDwell = DefaultMinDwell
	}
	if req.SwitchMinGainMS == 0 {
		req.SwitchMinGainMS = DefaultSwitchMinGainMS
	}
	if req.SwitchMinGainRatio == 0 {
		req.SwitchMinGainRatio = DefaultSwitchMinGainRatio
	}
	switch req.Mode {
	case ModeDirect:
		if !req.IsIPv6 {
			if !req.DirectAllowed {
				return Decision{}, ErrNoEligibleGateway
			}
			return Decision{Path: "DIRECT", Reason: "direct mode explicitly selected"}, nil
		}
	case ModeFixed, ModeAutomatic, ModePolicy:
		if strings.TrimSpace(req.Destination) == "" {
			return Decision{}, fmt.Errorf("%w: destination tag is required", ErrInvalidRequest)
		}
		if strings.TrimSpace(req.Destination) == "*" {
			return Decision{}, fmt.Errorf("%w: destination tag must not be *", ErrInvalidRequest)
		}
		// A tag is the ID of a destination set, and IDs are exact. A padded tag is not a tag.
		if req.Destination != strings.TrimSpace(req.Destination) {
			return Decision{}, fmt.Errorf("%w: destination tag must not have surrounding whitespace", ErrInvalidRequest)
		}
		if strings.TrimSpace(req.SourceDevice) == "" {
			return Decision{}, fmt.Errorf("%w: source device is required", ErrInvalidRequest)
		}
		if req.Now.IsZero() {
			return Decision{}, fmt.Errorf("%w: now is required", ErrInvalidRequest)
		}
		if (req.CurrentGateway == "") != req.CurrentSince.IsZero() {
			return Decision{}, fmt.Errorf("%w: current gateway and its selection time must be given together", ErrInvalidRequest)
		}
		// A selection time after now would hold the current gateway until the clock caught up.
		if req.CurrentSince.After(req.Now) {
			return Decision{}, fmt.Errorf("%w: current gateway selection time is after now", ErrInvalidRequest)
		}
	default:
		return Decision{}, fmt.Errorf("%w: unknown mode %q", ErrInvalidRequest, req.Mode)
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
			if req.Mode == ModeDirect {
				return Decision{}, ErrIPv6Blocked
			}
		default:
			return Decision{}, fmt.Errorf("%w: IPv6 mode must be explicitly BLOCK, TUNNEL or DIRECT", ErrInvalidRequest)
		}
	}
	if err := checkCandidates(req); err != nil {
		return Decision{}, err
	}
	var order []string
	if req.Mode == ModeFixed {
		var err error
		if order, err = fixedOrder(req); err != nil {
			return Decision{}, err
		}
	}
	authorizedGateways := req.GatewayAuthorizations[req.SourceDevice]
	eligible := make([]Candidate, 0, len(req.Candidates))
	for _, c := range req.Candidates {
		// FIXED uses the same configured set for both selection and dwell.
		if req.Mode == ModeFixed && !slices.Contains(order, c.ID) {
			continue
		}
		if !c.Approved || !c.Enabled || !c.Healthy || !c.Reachable || strings.TrimSpace(c.ID) == "" {
			continue
		}
		// A device may only egress through another gateway it is authorized to use.
		if c.ID == req.SourceDevice || !authorizedGateways[c.ID] {
			continue
		}
		// Telemetry is untrusted input. Invalid values are excluded, never ranked.
		if invalidMetric(c.LatencyMS) || c.LatencyMS < 0 || invalidMetric(c.LossPercent) || c.LossPercent < 0 || c.LossPercent > 100 || invalidMetric(c.LoadPercent) || c.LoadPercent < 0 || c.LoadPercent > 100 {
			continue
		}
		// Only a current measurement describes the gateway. Without one its state is unknown, and a zero latency is not a fast gateway.
		if !measuredRecently(c.MeasuredAt, req.Now, req.MaxMeasurementAge) {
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
	choice := Decision{Considered: len(eligible)}
	if req.Mode == ModeFixed {
		for _, id := range order {
			if _, ok := find(eligible, id); ok {
				choice.Path, choice.GatewayID, choice.Reason = "EGRESS", id, fixedReason(id, req.PrimaryGateway)
				break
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
			choice.Path, choice.GatewayID, choice.Reason = "EGRESS", eligible[0].ID, "lowest measured latency among authorized healthy candidates; tie-break by loss, load and ID"
		}
	}
	if choice.GatewayID == "" {
		// IPv6 reaches this point only in TUNNEL mode, which cannot fall back to DIRECT.
		if !req.IsIPv6 && req.FailureMode == FailOpen && req.DirectAllowed {
			return Decision{Path: "DIRECT", Reason: "fail-open explicitly permitted because no eligible egress remains", Considered: len(eligible)}, nil
		}
		return Decision{}, ErrNoEligibleGateway
	}
	return stabilize(req, eligible, choice), nil
}

// stabilize applies the stability rules of ROUTING-AND-EGRESS.md §7 to the gateway that ranking or configuration prefers.
func stabilize(req Request, eligible []Candidate, choice Decision) Decision {
	if req.CurrentGateway == "" || req.CurrentGateway == choice.GatewayID {
		return choice
	}
	cur, ok := find(eligible, req.CurrentGateway)
	if !ok {
		choice.Reason = "current gateway " + req.CurrentGateway + " is no longer eligible; " + choice.Reason
		return choice
	}
	switch {
	case req.Now.Sub(req.CurrentSince) < req.MinDwell:
		choice.GatewayID, choice.Reason = cur.ID, fmt.Sprintf("minimum dwell: keeping current gateway; selected less than %s ago", req.MinDwell)
	// FIXED has no challenger: once the dwell has passed, the configured order decides.
	case req.Mode != ModeFixed && !worthSwitching(cur, eligible[0], req):
		choice.GatewayID, choice.Reason = cur.ID, fmt.Sprintf("hysteresis: keeping current gateway; challenger %s is not at least %g ms and %g%% faster", eligible[0].ID, req.SwitchMinGainMS, req.SwitchMinGainRatio*100)
	}
	return choice
}

// measuredRecently accepts timestamps in [now - maxAge, now], with no future clock skew.
func measuredRecently(measuredAt, now time.Time, maxAge time.Duration) bool {
	age := now.Sub(measuredAt)
	return !measuredAt.IsZero() && age >= 0 && age <= maxAge
}

// worthSwitching reports whether the challenger's latency is lower than the current gateway's by both margins.
func worthSwitching(current, challenger Candidate, req Request) bool {
	gain := current.LatencyMS - challenger.LatencyMS
	return gain >= req.SwitchMinGainMS && gain >= current.LatencyMS*req.SwitchMinGainRatio
}

// fixedOrder returns the primary followed by the backups. Every configured ID must name a candidate exactly once and must not be the source device, so that a misspelled or looping ID is an error rather than a silent fall-over to a backup.
func fixedOrder(req Request) ([]string, error) {
	if strings.TrimSpace(req.PrimaryGateway) == "" {
		return nil, fmt.Errorf("%w: fixed mode requires primary gateway", ErrInvalidRequest)
	}
	known := make(map[string]bool, len(req.Candidates))
	for _, c := range req.Candidates {
		if strings.TrimSpace(c.ID) != "" {
			known[c.ID] = true
		}
	}
	order := append([]string{req.PrimaryGateway}, req.BackupGateways...)
	seen := make(map[string]bool, len(order))
	for _, id := range order {
		// A device configured as its own gateway is a loop by construction, not an ineligible gateway.
		if id == req.SourceDevice {
			return nil, fmt.Errorf("%w: fixed mode configures the source device %q as its own gateway", ErrInvalidRequest, id)
		}
		if !known[id] {
			return nil, fmt.Errorf("%w: configured gateway %q matches no candidate", ErrInvalidRequest, id)
		}
		if seen[id] {
			return nil, fmt.Errorf("%w: gateway %q is configured more than once", ErrInvalidRequest, id)
		}
		seen[id] = true
	}
	return order, nil
}

// checkCandidates rejects a gateway listed twice: matching by ID would then be ambiguous.
func checkCandidates(req Request) error {
	seen := make(map[string]bool, len(req.Candidates))
	for _, c := range req.Candidates {
		if strings.TrimSpace(c.ID) == "" {
			continue
		}
		if seen[c.ID] {
			return fmt.Errorf("%w: candidate %q is listed more than once", ErrInvalidRequest, c.ID)
		}
		seen[c.ID] = true
	}
	return nil
}

func find(candidates []Candidate, id string) (Candidate, bool) {
	for _, c := range candidates {
		if c.ID == id {
			return c, true
		}
	}
	return Candidate{}, false
}
func invalidMetric(v float64) bool { return math.IsNaN(v) || math.IsInf(v, 0) }

// allows reports whether the gateway lists the destination tag. A tag is the ID of a destination
// set, and IDs compare exactly: no case folding and no trimming, so two sets that differ only in
// case stay two sets. "*" would grant every destination, so it matches nothing.
func allows(allowed []string, destination string) bool {
	for _, v := range allowed {
		if v != "*" && v == destination {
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
