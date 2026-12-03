# MRSN Policy Compiler — Initial Implementation Contract

## Status
A non-privileged Go implementation exists in internal/policy and CLI cmd/mrsn-policy-check. It validates/evaluates JSON routing policy. It does not change host routes/firewalls, call NetBird, authorize network access or proxy traffic.

## Deterministic rules
- Any matching security deny is a veto across all scopes.
- Ordinary scope precedence: DEVICE > GROUP > REGION > GLOBAL.
- Within selected scope: exact domain > longest domain suffix > longest CIDR prefix > any.
- Wildcard *.example.com matches subdomains, not example.com.
- Protocol/port are predicates, not separate precedence dimensions.
- Equal scope + equal destination specificity + conflicting actions is a policy conflict.
- Conflicting rules from multiple matching groups are rejected, not arbitrarily selected.
- Egress must reference an approved gateway.
- Default action can be direct or deny, not egress.

## Boundary
Route selection never grants access. Substrate ACL and service authorization remain separate.

## Current limitations
JSON only; no NetBird adapter; no DNS resolution; no route/firewall mutation; no OS protocol/port enforcement; caller supplies the intended hostname. Shared CDN and encrypted DNS limitations remain.

## Verification
go test ./..., go vet ./..., and mrsn-policy-check validate examples/policy.json are required. Integration tests against pinned NetBird and real networks remain separate G0/G1 requirements.
