package egress

import (
	"testing"
	"time"
)

// Stability inputs proposed for Request (ROUTING-AND-EGRESS.md §7).
type Stability struct {
	Now                time.Time
	Current            string        // gateway in use, "" if none
	CurrentSince       time.Time     // when it was selected
	MinDwell           time.Duration // e.g. 30 s
	SwitchMinGainMS    float64       // e.g. 20
	SwitchMinGainRatio float64       // e.g. 0.20
	MaxMeasurementAge  time.Duration // e.g. 60 s
}

// fresh reports whether a candidate has a measurement that is recent enough to rank.
func fresh(measuredAt time.Time, s Stability) bool {
	return !measuredAt.IsZero() && s.Now.Sub(measuredAt) <= s.MaxMeasurementAge
}

// keepCurrent reports whether the gateway already in use should stay selected.
// best is the top-ranked eligible candidate; eligible excludes unhealthy and stale ones.
func keepCurrent(s Stability, best Candidate, eligible []Candidate) bool {
	for _, cur := range eligible {
		if cur.ID != s.Current {
			continue
		}
		if cur.ID == best.ID || s.Now.Sub(s.CurrentSince) < s.MinDwell {
			return true
		}
		gain := cur.LatencyMS - best.LatencyMS
		return gain < s.SwitchMinGainMS || gain < cur.LatencyMS*s.SwitchMinGainRatio
	}
	return false // the current gateway is no longer eligible: switch immediately
}

func TestFix_NoFlapOnNoiseButSwitchOnRealGain(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := Stability{Now: now, Current: "hk", CurrentSince: now.Add(-5 * time.Minute), MinDwell: 30 * time.Second, SwitchMinGainMS: 20, SwitchMinGainRatio: 0.20, MaxMeasurementAge: time.Minute}
	hk, my := candidate("hk", 40.1), candidate("my", 40.0)
	if !keepCurrent(s, my, []Candidate{my, hk}) {
		t.Fatal("0.1 ms must not trigger a switch")
	}
	hk.LatencyMS, my.LatencyMS = 120, 60
	if keepCurrent(s, my, []Candidate{my, hk}) {
		t.Fatal("60 ms and 50% gain must trigger a switch")
	}
	s.CurrentSince = now.Add(-5 * time.Second)
	if !keepCurrent(s, my, []Candidate{my, hk}) {
		t.Fatal("dwell time must hold the current gateway")
	}
	if keepCurrent(s, my, []Candidate{my}) {
		t.Fatal("an ineligible current gateway must be replaced at once")
	}
	if fresh(time.Time{}, s) || fresh(now.Add(-2*time.Minute), s) || !fresh(now.Add(-10*time.Second), s) {
		t.Fatal("freshness check is wrong")
	}
}
