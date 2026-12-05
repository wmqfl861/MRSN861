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
	listed := r.List()
	listedCodes := make(map[string]bool, len(listed))
	for i, region := range listed {
		if i > 0 && listed[i-1].Code >= region.Code {
			t.Fatalf("List() is not sorted by unique code: %q before %q", listed[i-1].Code, region.Code)
		}
		listedCodes[region.Code] = true
	}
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
		if !listedCodes[tc.code] {
			t.Errorf("List() is missing required code %q", tc.code)
		}
		for _, key := range append([]string{tc.code, tc.name}, tc.keys...) {
			got, ok := r.Resolve(key)
			if !ok || got.Code != tc.code || got.CountryCode != tc.country || got.PolicyClass != tc.class {
				t.Errorf("Resolve(%q) -> %+v, %v", key, got, ok)
			}
		}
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

func TestLoadRejectsDuplicateKeys(t *testing.T) {
	const fields = `"code":"XX","name":"Example","country_code":"XX","policy_class":"OVERSEAS"`
	for _, tc := range []struct {
		name string
		json string
	}{
		{"top-level duplicate", `{"version":1,"version":1,"regions":[{` + fields + `}]}`},
		{"top-level case variant", `{"version":1,"Version":1,"regions":[{` + fields + `}]}`},
		{"nested duplicate", `{"version":1,"regions":[{` + fields + `,"name":"Example"}]}`},
		{"nested case variant", `{"version":1,"regions":[{` + fields + `,"Name":"Example"}]}`},
		{"nested escaped duplicate", `{"version":1,"regions":[{` + fields + `,"\u006eame":"Example"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r, err := Load([]byte(tc.json)); err == nil || r != nil {
				t.Errorf("want a load error and no registry, got registry %v (err=%v)", r, err)
			}
		})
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
	r, err := New(File{Version: 1, Regions: []Region{
		{Code: "XX", Name: "Example", CountryCode: "XX", PolicyClass: ClassOverseas, Aliases: []string{"fixture"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := r.Resolve("XX")
	if !ok {
		t.Fatal("XX does not resolve")
	}
	got.Code, got.Aliases[0] = "changed", "changed"
	if again, _ := r.Resolve("XX"); again.Code != "XX" || again.Aliases[0] != "fixture" {
		t.Fatalf("Resolve result shares state with the registry: %+v", again)
	}
	listed := r.List()
	listed[0].Code, listed[0].Aliases[0] = "changed", "changed"
	if again := r.List()[0]; again.Code != "XX" || again.Aliases[0] != "fixture" {
		t.Fatalf("List result shares state with the registry: %+v", again)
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
