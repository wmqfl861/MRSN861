# Data-driven Region Registry

MRSN separates the concrete deployment region from the three routing policy classes:
- MAINLAND_CHINA
- HONG_KONG
- OVERSEAS

A concrete region has a configurable code, display name, ISO 3166-1 alpha-2 country code, policy class and aliases. The shipped configuration is `configs/regions.json`; its seed data includes CN-MAINLAND, HK, MY and US. Future locations are added by configuration without modifying application source.

The registry validates unique codes, unambiguous aliases, country-code shape and allowed policy classes. Region metadata is descriptive/policy input only; it does not assert that a network route is reachable or grant device access.

## API and immutability
`Load(data []byte)` decodes exactly one JSON value and rejects unknown fields, trailing content and duplicate keys (including case variants) at any object depth. The CLI uses this same loader for `--regions`. `New(File)` validates an already-decoded value; use `Load` to retain the original JSON key checks.

`Resolve(value)` matches a code, name or alias case-insensitively and returns the region; `List()` returns every region sorted by code. Both return copies, so changing a result never changes the registry.

A registry is immutable once it has been built. There is no runtime `Add` (removed after CR-21, where `Add` racing with `Resolve` was reported as a data race): a new region is a change to `configs/regions.json`, picked up by loading a new registry. Concurrent `Resolve` and `List` calls are therefore race-free without a lock (CR-21).

The registry is also the source of the region codes a policy may be scoped to: `mrsn-policy-check` loads it through `--regions`, so a region scope that names no region is rejected instead of compiling into a rule that never matches (CR-08).
