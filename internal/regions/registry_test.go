package regions

import (
	"os"
	"strings"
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

func TestLoadAndResolveInitialRegions(t *testing.T) {
	data := []byte(`{"version":1,"regions":[
 {"code":"CN-MAINLAND","name":"Mainland China","country_code":"CN","policy_class":"MAINLAND_CHINA","aliases":["中国内地","中国大陆"]},
 {"code":"HK","name":"Hong Kong","country_code":"HK","policy_class":"HONG_KONG","aliases":["香港"]},
 {"code":"MY","name":"Malaysia","country_code":"MY","policy_class":"OVERSEAS","aliases":["马来西亚"]},
 {"code":"US","name":"United States","country_code":"US","policy_class":"OVERSEAS","aliases":["USA","美国"]}
 ]}`)
	r, err := Load(data)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := r.Resolve("中国大陆")
	if !ok || got.Code != "CN-MAINLAND" || got.PolicyClass != ClassMainlandChina {
		t.Fatalf("%+v %v", got, ok)
	}
	if len(r.List()) != 4 {
		t.Fatalf("regions=%d", len(r.List()))
	}
}

// CN-MAINLAND and HK are the region IDs the examples scope their rules and context to.
func TestShippedRegistryResolvesExampleRegionIDs(t *testing.T) {
	r := loadShipped(t)
	for _, tc := range []struct {
		code, name, country string
		class               PolicyClass
		keys                []string
	}{
		{"CN-MAINLAND", "Mainland China", "CN", ClassMainlandChina, []string{"中国内地", "中国大陆", " cn-mainland "}},
		{"HK", "Hong Kong", "HK", ClassHongKong, []string{"香港", "hong kong"}},
		{"MY", "Malaysia", "MY", ClassOverseas, []string{"马来西亚"}},
		{"US", "United States", "US", ClassOverseas, []string{"USA", "美国"}},
	} {
		for _, key := range append([]string{tc.code, tc.name}, tc.keys...) {
			got, ok := r.Resolve(key)
			if !ok || got.Code != tc.code || got.CountryCode != tc.country || got.PolicyClass != tc.class {
				t.Errorf("Resolve(%q) -> %+v, %v", key, got, ok)
			}
		}
	}
	if got := r.List(); len(got) != 4 || got[0].Code != "CN-MAINLAND" || got[3].Code != "US" {
		t.Fatalf("List() = %+v", got)
	}
}

func TestFutureRegionComesFromConfiguration(t *testing.T) {
	r, err := Load([]byte(`{"version":1,"regions":[
	 {"code":"JP","name":"Japan","country_code":"JP","policy_class":"OVERSEAS","aliases":["日本"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"JP", "Japan", "日本"} {
		if got, ok := r.Resolve(key); !ok || got.Code != "JP" || got.PolicyClass != ClassOverseas {
			t.Fatalf("Resolve(%q) -> %+v, %v", key, got, ok)
		}
	}
}

func TestRejectAmbiguousAliases(t *testing.T) {
	_, err := New(File{Version: 1, Regions: []Region{
		{Code: "MY", Name: "Malaysia", CountryCode: "MY", PolicyClass: ClassOverseas, Aliases: []string{"Malaya"}},
		{Code: "SG", Name: "Singapore", CountryCode: "SG", PolicyClass: ClassOverseas, Aliases: []string{"Malaya"}},
	}})
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("got %v", err)
	}
}

func TestRejectUnknownFields(t *testing.T) {
	_, err := Load([]byte(`{"version":1,"unexpected":true,"regions":[{"code":"US","name":"USA","country_code":"US","policy_class":"OVERSEAS"}]}`))
	if err == nil {
		t.Fatal("expected unknown JSON field rejected")
	}
}

func TestRejectInvalidPolicyClass(t *testing.T) {
	_, err := New(File{Version: 1, Regions: []Region{{Code: "XX", Name: "Example", CountryCode: "XX", PolicyClass: "DIRECT"}}})
	if err == nil {
		t.Fatal("expected invalid class rejected")
	}
}

func TestRejectInvalidRegionIdentity(t *testing.T) {
	for _, r := range []Region{
		{Code: "XX", Name: "Example", CountryCode: "1!", PolicyClass: ClassOverseas},
		{Code: "XX", Name: "Example", CountryCode: "CNH", PolicyClass: ClassOverseas},
		{Code: "XX", Name: "Example", CountryCode: "", PolicyClass: ClassOverseas},
		{Code: "XX", Name: "  ", CountryCode: "XX", PolicyClass: ClassOverseas},
		{Code: "X", Name: "Example", CountryCode: "XX", PolicyClass: ClassOverseas},
		{Code: "X!", Name: "Example", CountryCode: "XX", PolicyClass: ClassOverseas},
	} {
		if _, err := New(File{Version: 1, Regions: []Region{r}}); err == nil {
			t.Errorf("region %+v accepted", r)
		}
	}
}

func TestRejectDuplicateRegionCode(t *testing.T) {
	region := Region{Code: "US", Name: "United States", CountryCode: "US", PolicyClass: ClassOverseas}
	if _, err := New(File{Version: 1, Regions: []Region{region, region}}); err == nil {
		t.Fatal("duplicate region code accepted")
	}
}

func TestNewDoesNotRetainCallerAliasSlice(t *testing.T) {
	aliases := []string{"USA"}
	r, err := New(File{Version: 1, Regions: []Region{{Code: "US", Name: "United States", CountryCode: "US", PolicyClass: ClassOverseas, Aliases: aliases}}})
	if err != nil {
		t.Fatal(err)
	}
	aliases[0] = "changed"
	if got, ok := r.Resolve("USA"); !ok || got.Code != "US" {
		t.Fatal("registry must not retain caller-owned alias slice")
	}
	if got := r.List()[0]; len(got.Aliases) != 1 || got.Aliases[0] != "USA" {
		t.Fatalf("List exposes the caller's slice: %+v", got)
	}
}

func TestReturnedRegionsAreCopies(t *testing.T) {
	r := loadShipped(t)
	got, ok := r.Resolve("US")
	if !ok {
		t.Fatal("US does not resolve")
	}
	got.Code, got.Aliases[0] = "changed", "changed"
	listed := r.List()
	listed[0].Code, listed[3].Aliases[0] = "changed", "changed"
	if again, _ := r.Resolve("US"); again.Code != "US" || again.Aliases[0] != "USA" {
		t.Fatalf("Resolve result shares state with the registry: %+v", again)
	}
	if first, last := r.List()[0], r.List()[3]; first.Code != "CN-MAINLAND" || last.Aliases[0] != "USA" {
		t.Fatalf("List result shares state with the registry: %+v, %+v", first, last)
	}
}

// The registry has no runtime mutation, so concurrent readers need no lock.
func TestRegistryConcurrentReadsAreRaceFree(t *testing.T) {
	r := loadShipped(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				got, ok := r.Resolve("hk")
				if !ok || got.Code != "HK" {
					t.Errorf("Resolve(\"hk\") -> %+v, %v", got, ok)
					return
				}
				got.Aliases[0] = "changed"
				for _, v := range r.List() {
					v.Code = "changed"
				}
			}
		}()
	}
	wg.Wait()
	if got, _ := r.Resolve("HK"); got.Code != "HK" || got.Aliases[0] != "香港" {
		t.Fatalf("registry changed during concurrent reads: %+v", got)
	}
}
