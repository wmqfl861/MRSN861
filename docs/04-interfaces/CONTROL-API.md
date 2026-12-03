# MRSN V1.0 — Proposed Control API

## 1. Principles
Version all APIs and Protobuf packages. Authenticate Agents with per-device mTLS. Authenticate administrators with WebAuthn/passkey and MFA. Sign and version desired-state configuration. Make mutations idempotent where possible. Include request IDs and audit context. Never transmit private keys. Agent telemetry is observational and cannot grant roles or change ACLs.

## 2. Admin REST resources (proposed)
Authentication:
- POST /api/v1/auth/challenge
- POST /api/v1/auth/verify
- POST /api/v1/auth/logout
- GET /api/v1/me

Devices:
- GET /api/v1/servers
- POST /api/v1/enrollments
- POST /api/v1/enrollments/{id}/approve
- POST /api/v1/servers/{id}/revoke
- GET /api/v1/servers/{id}/endpoints

Network:
- GET /api/v1/network/topology
- GET /api/v1/relays
- GET /api/v1/egress
- POST /api/v1/egress/candidates
- PATCH /api/v1/egress/candidates/{id}
- GET /api/v1/measurements

Policies:
- GET/POST /api/v1/routing-policies
- PATCH /api/v1/routing-policies/{id}
- POST /api/v1/routing-policies/{id}/simulate
- POST /api/v1/routing-policies/{id}/validate
- POST /api/v1/routing-policies/{id}/apply
- GET/POST /api/v1/access-policies

DNS/services:
- GET/POST /api/v1/dns/records
- GET/POST /api/v1/services
- PATCH /api/v1/services/{id}
- POST /api/v1/services/{id}/enable
- POST /api/v1/services/{id}/disable

Operations:
- GET /api/v1/audit
- GET /api/v1/config-versions
- POST /api/v1/config-versions/{id}/rollback
- GET /api/v1/health

These are proposed interfaces, not implemented endpoints.

## 3. Agent gRPC services (proposed)
EnrollmentService: BeginEnrollment, CompleteEnrollment, RenewDeviceCertificate, RevokeAcknowledgement.

ConfigurationService: FetchDesiredConfig, WatchConfigUpdates, AcknowledgeConfig, ReportConfigFailure, RequestRollback.

EndpointService: ReportEndpointCandidates, ReportInterfaceState, ReportReachability, ReportNatObservation.

PeerService: FetchPeerCandidates, ReportPeerPathState, ReportRelayState.

TelemetryService: ReportHeartbeat, ReportNetworkMeasurements, ReportSecurityPosture.

ServiceRegistryService: RegisterService, UpdateServiceHealth, WithdrawService.

Agent reports cannot approve devices, grant egress or modify ACLs.

## 4. Signed configuration envelope
Include schema version, device UUID, monotonic config version, issue/expiry time, policy snapshot, peer public keys/endpoints, relay candidates, routing/DNS/firewall intent, service registrations, content hash and controller signature.

Agent verifies signature, target device, schema, version monotonicity and expiry before applying.

## 5. Transactional apply
Download candidate -> verify -> validate ACL/routes/loops/firewall -> save known-good state -> staged apply -> verify management/control path and health -> acknowledge -> commit. Timeout/failure triggers rollback.

## 6. Error codes
AUTH_REQUIRED, DEVICE_REVOKED, ENROLLMENT_EXPIRED, POLICY_DENIED, POLICY_CONFLICT, ROUTE_LOOP, EGRESS_NOT_AUTHORIZED, ENDPOINT_STALE, DESTINATION_UNREACHABLE, IPV6_POLICY_MISMATCH, CONFIG_SIGNATURE_INVALID, CONFIG_VERSION_ROLLBACK, APPLY_FAILED, ROLLBACK_COMPLETED, CONTROLLER_UNAVAILABLE.

## 7. Compatibility
Agent reports schema and feature capabilities. Controller must not send unsupported mandatory features. Maintain minimum supported Agent version. Test Protobuf compatibility before schema changes.
