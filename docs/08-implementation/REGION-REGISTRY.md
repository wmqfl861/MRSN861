# Data-driven Region Registry

MRSN separates the concrete deployment region from the three routing policy classes:
- MAINLAND_CHINA
- HONG_KONG
- OVERSEAS

A concrete region has a configurable code, display name, ISO 3166-1 alpha-2 country code, policy class and aliases. Current seed data includes CN-MAINLAND, HK, MY and US. Future locations are added by configuration without modifying application source.

The registry validates unique codes, unambiguous aliases, country-code shape and allowed policy classes. Unknown JSON fields are rejected. Region metadata is descriptive/policy input only; it does not assert that a network route is reachable or grant device access.
