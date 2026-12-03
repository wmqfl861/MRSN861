package regions

import (
	"os"
	"sync"
	"testing"
)

func loadShipped(t *testing.T) *Registry {
	t.Helper()
	data, err := os.ReadFile("../../configs/regions.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Load(data)
	if err != nil {
		t.Fatalf("configs/regions.json does not load: %v", err)
	}
	return r
}

// examples/policy.json scopes a rule to region "MAINLAND_CHINA"; examples/context.json uses "HONG_KONG".
func TestReview_ExampleRegionIDsDoNotResolve(t *testing.T) {
	r := loadShipped(t)
	for _, id := range []string{"MAINLAND_CHINA", "HONG_KONG", "OVERSEAS", "CN-MAINLAND", "HK"} {
		got, ok := r.Resolve(id)
		t.Logf("Resolve(%q) -> ok=%v code=%q class=%q", id, ok, got.Code, got.PolicyClass)
	}
	if _, ok := r.Resolve("MAINLAND_CHINA"); !ok {
		t.Errorf("the region ID used by examples/policy.json is not a region in configs/regions.json")
	}
}

func TestReview_RegistryIsNotSafeForConcurrentUse(t *testing.T) {
	r := loadShipped(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_, _ = r.Resolve("HK")
		}
	}()
	go func() {
		defer wg.Done()
		_ = r.Add(Region{Code: "JP", Name: "Japan", CountryCode: "JP", PolicyClass: ClassOverseas})
	}()
	wg.Wait()
}
