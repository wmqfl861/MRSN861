package regions

import (
	"strings"
	"testing"
)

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
func TestAddFutureRegionWithoutCodeChange(t *testing.T) {
	r, err := New(File{Version: 1, Regions: []Region{{Code: "CN-MAINLAND", Name: "Mainland China", CountryCode: "CN", PolicyClass: ClassMainlandChina}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Add(Region{Code: "JP", Name: "Japan", CountryCode: "JP", PolicyClass: ClassOverseas, Aliases: []string{"日本"}}); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Resolve("日本"); !ok || got.Code != "JP" {
		t.Fatalf("%+v %v", got, ok)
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

func TestRejectInvalidCountryCode(t *testing.T) {
	_, err := New(File{Version: 1, Regions: []Region{{Code: "XX", Name: "Example", CountryCode: "1!", PolicyClass: ClassOverseas}}})
	if err == nil {
		t.Fatal("expected malformed ISO country code rejected")
	}
}

func TestAddCopiesAliasSlice(t *testing.T) {
	r, err := New(File{Version: 1, Regions: []Region{{Code: "US", Name: "United States", CountryCode: "US", PolicyClass: ClassOverseas}}})
	if err != nil {
		t.Fatal(err)
	}
	aliases := []string{"USA"}
	if err = r.Add(Region{Code: "JP", Name: "Japan", CountryCode: "JP", PolicyClass: ClassOverseas, Aliases: aliases}); err != nil {
		t.Fatal(err)
	}
	aliases[0] = "changed"
	if _, ok := r.Resolve("USA"); !ok {
		t.Fatal("registry must not retain caller-owned alias slice")
	}
}
func TestAddRejectsMalformedCountryCode(t *testing.T) {
	r, err := New(File{Version: 1, Regions: []Region{{Code: "US", Name: "United States", CountryCode: "US", PolicyClass: ClassOverseas}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Add(Region{Code: "JP", Name: "Japan", CountryCode: "1!", PolicyClass: ClassOverseas}); err == nil {
		t.Fatal("malformed country code accepted")
	}
}
