package regions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

type PolicyClass string

const (
	ClassMainlandChina PolicyClass = "MAINLAND_CHINA"
	ClassHongKong      PolicyClass = "HONG_KONG"
	ClassOverseas      PolicyClass = "OVERSEAS"
)

type Region struct {
	Code        string      `json:"code"`
	Name        string      `json:"name"`
	CountryCode string      `json:"country_code"`
	PolicyClass PolicyClass `json:"policy_class"`
	Aliases     []string    `json:"aliases,omitempty"`
}
type File struct {
	Version int      `json:"version"`
	Regions []Region `json:"regions"`
}
type Registry struct {
	byCode  map[string]Region
	aliases map[string]string
}

func Load(data []byte) (*Registry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("decode region registry: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("decode region registry: expected exactly one JSON value")
	}
	return New(f)
}
func New(f File) (*Registry, error) {
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported region registry version %d", f.Version)
	}
	if len(f.Regions) == 0 {
		return nil, fmt.Errorf("region registry must contain at least one region")
	}
	r := &Registry{byCode: map[string]Region{}, aliases: map[string]string{}}
	for _, v := range f.Regions {
		v.Code = strings.ToUpper(strings.TrimSpace(v.Code))
		v.Name = strings.TrimSpace(v.Name)
		v.CountryCode = strings.ToUpper(strings.TrimSpace(v.CountryCode))
		if !validCode(v.Code) || v.Name == "" || !validCountryCode(v.CountryCode) {
			return nil, fmt.Errorf("invalid region identity: %+v", v)
		}
		if v.PolicyClass != ClassMainlandChina && v.PolicyClass != ClassHongKong && v.PolicyClass != ClassOverseas {
			return nil, fmt.Errorf("region %s has invalid policy class %q", v.Code, v.PolicyClass)
		}
		if _, ok := r.byCode[v.Code]; ok {
			return nil, fmt.Errorf("duplicate region code %s", v.Code)
		}
		r.byCode[v.Code] = v
		for _, alias := range append([]string{v.Code, v.Name}, v.Aliases...) {
			key := normalize(alias)
			if key == "" {
				return nil, fmt.Errorf("region %s has empty alias", v.Code)
			}
			if prior, ok := r.aliases[key]; ok && prior != v.Code {
				return nil, fmt.Errorf("region alias %q is ambiguous between %s and %s", alias, prior, v.Code)
			}
			r.aliases[key] = v.Code
		}
	}
	return r, nil
}
func (r *Registry) Resolve(value string) (Region, bool) {
	if r == nil {
		return Region{}, false
	}
	code, ok := r.aliases[normalize(value)]
	if !ok {
		return Region{}, false
	}
	v, ok := r.byCode[code]
	return clone(v), ok
}
func (r *Registry) List() []Region {
	if r == nil {
		return nil
	}
	out := make([]Region, 0, len(r.byCode))
	for _, v := range r.byCode {
		out = append(out, clone(v))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
func (r *Registry) Add(v Region) error {
	if r == nil {
		return fmt.Errorf("nil region registry")
	}
	v.Code = strings.ToUpper(strings.TrimSpace(v.Code))
	v.Name = strings.TrimSpace(v.Name)
	v.CountryCode = strings.ToUpper(strings.TrimSpace(v.CountryCode))
	if !validCode(v.Code) || v.Name == "" || !validCountryCode(v.CountryCode) {
		return fmt.Errorf("invalid region identity")
	}
	if v.PolicyClass != ClassMainlandChina && v.PolicyClass != ClassHongKong && v.PolicyClass != ClassOverseas {
		return fmt.Errorf("invalid policy class")
	}
	if _, ok := r.byCode[v.Code]; ok {
		return fmt.Errorf("duplicate region code %s", v.Code)
	}
	for _, alias := range append([]string{v.Code, v.Name}, v.Aliases...) {
		key := normalize(alias)
		if key == "" {
			return fmt.Errorf("empty alias")
		}
		if prior, ok := r.aliases[key]; ok {
			return fmt.Errorf("region alias %q already maps to %s", alias, prior)
		}
	}
	r.byCode[v.Code] = clone(v)
	for _, alias := range append([]string{v.Code, v.Name}, v.Aliases...) {
		r.aliases[normalize(alias)] = v.Code
	}
	return nil
}
func validCountryCode(v string) bool {
	if len(v) != 2 {
		return false
	}
	for _, c := range v {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}
func validCode(v string) bool {
	if len(v) < 2 || len(v) > 32 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}
func normalize(v string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(v)), " "))
}
func clone(v Region) Region { v.Aliases = append([]string(nil), v.Aliases...); return v }
