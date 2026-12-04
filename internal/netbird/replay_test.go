package netbird

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The bodies below carry every field of the OpenAPI-generated types of NetBird v0.84.1
// (tag v0.84.1, commit c3cbccc), including the ones this adapter does not read.

const recordedPeers = `[
  {
    "id": "chacbco6lnnbn6cg5s90",
    "name": "cn-01",
    "ip": "100.96.0.11",
    "ipv6": "fd00:1234::11",
    "connection_ip": "203.0.113.10",
    "connected": true,
    "last_seen": "2026-12-04T08:00:00.123456789Z",
    "os": "Debian GNU/Linux 12 (bookworm)",
    "groups": [
      {"id": "chacbco6lnnbn6cg5s91", "name": "All", "issued": "api", "peers_count": 2, "resources_count": 0},
      {"id": "chacbco6lnnbn6cg5s92", "name": "mrsn-peers", "issued": "api", "peers_count": 1, "resources_count": 0}
    ],
    "approval_required": false,
    "city_name": "Hong Kong",
    "country_code": "HK",
    "created_at": "2026-11-01T10:00:00.000000001Z",
    "dns_label": "cn-01",
    "ephemeral": false,
    "extra_dns_labels": [],
    "geoname_id": 1819729,
    "hostname": "cn-01",
    "inactivity_expiration_enabled": false,
    "kernel_version": "6.1.0-26-amd64",
    "last_login": "2026-12-04T07:00:00Z",
    "login_expiration_enabled": true,
    "login_expired": false,
    "network_addresses": [{"mac": "00:15:5d:00:00:01", "net_ip": "192.168.1.10/24"}],
    "serial_number": "",
    "ssh_enabled": false,
    "ui_version": "",
    "user_id": "auth0|655d4a2b",
    "version": "0.84.1"
  },
  {
    "id": "chacbco6lnnbn6cg5s93",
    "name": "us-01",
    "ip": "100.96.0.12",
    "connection_ip": "198.51.100.7",
    "connected": false,
    "last_seen": "2026-12-03T22:10:05Z",
    "os": "Windows 11 Pro",
    "groups": [],
    "approval_required": false,
    "city_name": "San Jose",
    "country_code": "US",
    "created_at": "2026-11-01T10:00:00Z",
    "dns_label": "us-01",
    "ephemeral": false,
    "extra_dns_labels": null,
    "geoname_id": 5392171,
    "hostname": "us-01",
    "inactivity_expiration_enabled": false,
    "kernel_version": "",
    "last_login": "2026-12-03T22:00:00Z",
    "login_expiration_enabled": true,
    "login_expired": false,
    "serial_number": "",
    "ssh_enabled": false,
    "ui_version": "",
    "user_id": "auth0|655d4a2b",
    "version": "0.84.1"
  }
]`

const recordedGroups = `[
  {
    "id": "chacbco6lnnbn6cg5s91",
    "name": "All",
    "issued": "api",
    "peers": [
      {"id": "chacbco6lnnbn6cg5s90", "name": "cn-01"},
      {"id": "chacbco6lnnbn6cg5s93", "name": "us-01"}
    ],
    "peers_count": 2,
    "resources": null,
    "resources_count": 0
  },
  {
    "id": "chacbco6lnnbn6cg5s92",
    "name": "mrsn-peers",
    "issued": "api",
    "peers": [{"id": "chacbco6lnnbn6cg5s90", "name": "cn-01"}],
    "peers_count": 1,
    "resources": [],
    "resources_count": 0
  }
]`

const recordedCreatedGroup = `{
  "id": "chacbco6lnnbn6cg5s9a",
  "name": "mrsn-egress-us",
  "issued": "api",
  "peers": [{"id": "chacbco6lnnbn6cg5s93", "name": "us-01"}],
  "peers_count": 1,
  "resources": [],
  "resources_count": 0
}`

const recordedCreatedSetupKey = `{
  "allow_extra_dns_labels": false,
  "auto_groups": ["chacbco6lnnbn6cg5s92"],
  "ephemeral": false,
  "expires": "2026-12-05T08:00:00.123456789Z",
  "id": "chacbco6lnnbn6cg5s95",
  "key": "A616097E-FCF0-48FA-9354-CA4A61142761",
  "last_used": "0001-01-01T00:00:00Z",
  "name": "mrsn-enroll-req-7f3a",
  "revoked": false,
  "state": "valid",
  "type": "one-off",
  "updated_at": "2026-12-04T08:00:00.123456789Z",
  "usage_limit": 1,
  "used_times": 0,
  "valid": true
}`

const recordedSetupKeys = `[
  {
    "allow_extra_dns_labels": false,
    "auto_groups": ["chacbco6lnnbn6cg5s92"],
    "ephemeral": false,
    "expires": "2027-01-03T08:00:00.123456789Z",
    "id": "chacbco6lnnbn6cg5s97",
    "key": "C0D42****",
    "last_used": "2026-11-20T11:30:00Z",
    "name": "Default key",
    "revoked": false,
    "state": "valid",
    "type": "reusable",
    "updated_at": "2026-12-04T08:00:00.123456789Z",
    "usage_limit": 0,
    "used_times": 3,
    "valid": true
  },
  {
    "allow_extra_dns_labels": false,
    "auto_groups": ["chacbco6lnnbn6cg5s91"],
    "ephemeral": false,
    "expires": "2026-12-05T08:00:00Z",
    "id": "chacbco6lnnbn6cg5s98",
    "key": "D0E12****",
    "last_used": "2026-12-04T09:00:00Z",
    "name": "mrsn-enroll-req-1c9e",
    "revoked": false,
    "state": "overused",
    "type": "one-off",
    "updated_at": "2026-12-04T09:00:00Z",
    "usage_limit": 1,
    "used_times": 1,
    "valid": false
  }
]`

const recordedPolicies = `[
  {
    "id": "chacbco6lnnbn6cg5sa0",
    "name": "Default",
    "description": "This is a default rule that allows connections between all the resources",
    "enabled": true,
    "source_posture_checks": null,
    "rules": [
      {
        "id": "chacbco6lnnbn6cg5sa0",
        "name": "Default",
        "description": "This is a default rule that allows connections between all the resources",
        "enabled": true,
        "action": "accept",
        "bidirectional": true,
        "protocol": "all",
        "sources": [{"id": "chacbco6lnnbn6cg5s91", "name": "All", "peers_count": 2}],
        "destinations": [{"id": "chacbco6lnnbn6cg5s91", "name": "All", "peers_count": 2, "resources_count": 0}]
      }
    ]
  },
  {
    "id": "chacbco6lnnbn6cg5sa1",
    "name": "mrsn-admin-to-servers",
    "description": "",
    "enabled": true,
    "source_posture_checks": ["chacbco6lnnbn6cg5sb0"],
    "rules": [
      {
        "id": "chacbco6lnnbn6cg5sa2",
        "name": "ssh",
        "description": "",
        "enabled": true,
        "action": "accept",
        "bidirectional": false,
        "protocol": "tcp",
        "ports": ["22"],
        "sources": [{"id": "chacbco6lnnbn6cg5sa3", "name": "mrsn-admins", "peers_count": 1}],
        "destinations": [{"id": "chacbco6lnnbn6cg5sa4", "name": "mrsn-servers", "peers_count": 4, "resources_count": 0}]
      },
      {
        "id": "chacbco6lnnbn6cg5sa5",
        "name": "to-shared-subnet",
        "description": "reached over the egress gateway",
        "enabled": false,
        "action": "accept",
        "bidirectional": false,
        "protocol": "tcp",
        "port_ranges": [{"start": 8000, "end": 8080}, {"start": 443, "end": 443}],
        "sources": [{"id": "chacbco6lnnbn6cg5sa3", "name": "mrsn-admins", "peers_count": 1}],
        "destinationResource": {"id": "chacbco6lnnbn6cg5sa6", "type": "subnet"}
      },
      {
        "id": "chacbco6lnnbn6cg5sa7",
        "name": "netbird-ssh",
        "description": "",
        "enabled": true,
        "action": "accept",
        "bidirectional": false,
        "protocol": "netbird-ssh",
        "authorized_groups": {"chacbco6lnnbn6cg5sa3": ["admin"]},
        "sources": [{"id": "chacbco6lnnbn6cg5sa3", "name": "mrsn-admins", "peers_count": 1}],
        "destinations": [{"id": "chacbco6lnnbn6cg5sa4", "name": "mrsn-servers", "peers_count": 4, "resources_count": 0}]
      }
    ]
  }
]`

func TestListPeersDecodesRecordedResponse(t *testing.T) {
	c, sentLog := newReplayClient(t, map[string]replayReply{"GET /api/peers": {body: recordedPeers}})
	peers, err := c.ListPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 {
		t.Fatalf("got %d peers", len(peers))
	}
	want := Peer{
		ID: "chacbco6lnnbn6cg5s90", Name: "cn-01", IP: "100.96.0.11", IPv6: "fd00:1234::11",
		ConnectionIP: "203.0.113.10", Connected: true,
		LastSeen: time.Date(2026, time.December, 4, 8, 0, 0, 123456789, time.UTC),
		OS:       "Debian GNU/Linux 12 (bookworm)",
		Groups: []GroupMinimum{
			{ID: "chacbco6lnnbn6cg5s91", Name: "All", PeersCount: 2},
			{ID: "chacbco6lnnbn6cg5s92", Name: "mrsn-peers", PeersCount: 1},
		},
	}
	if !reflect.DeepEqual(peers[0], want) {
		t.Errorf("decoded\n%+v\nwant\n%+v", peers[0], want)
	}
	// No IPv6 address is assigned and the peer is in no group.
	if us := peers[1]; us.IPv6 != "" || len(us.Groups) != 0 || !us.LastSeen.Equal(time.Date(2026, time.December, 3, 22, 10, 5, 0, time.UTC)) {
		t.Errorf("decoded %+v", us)
	}
	recorded := sentLog()
	if len(recorded) != 1 || recorded[0].method != http.MethodGet || recorded[0].path != "/api/peers" || recorded[0].auth != "Token test-secret" || recorded[0].body != "" {
		t.Errorf("adapter sent %+v", recorded)
	}
}

func TestListGroupsDecodesRecordedResponse(t *testing.T) {
	c, _ := newReplayClient(t, map[string]replayReply{"GET /api/groups": {body: recordedGroups}})
	groups, err := c.ListGroups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Group{{ID: "chacbco6lnnbn6cg5s91", Name: "All", PeersCount: 2}, {ID: "chacbco6lnnbn6cg5s92", Name: "mrsn-peers", PeersCount: 1}}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("decoded %+v", groups)
	}
}

func TestCreateGroupSendsDocumentedRequest(t *testing.T) {
	c, sentLog := newReplayClient(t, map[string]replayReply{"POST /api/groups": {body: recordedCreatedGroup}})
	group, err := c.CreateGroup(context.Background(), CreateGroupRequest{Name: "mrsn-egress-us", Peers: []string{"chacbco6lnnbn6cg5s93"}})
	if err != nil {
		t.Fatal(err)
	}
	if group != (Group{ID: "chacbco6lnnbn6cg5s9a", Name: "mrsn-egress-us", PeersCount: 1}) {
		t.Errorf("decoded %+v", group)
	}
	recorded := sentLog()
	if len(recorded) != 1 || recorded[0].body != `{"name":"mrsn-egress-us","peers":["chacbco6lnnbn6cg5s93"]}` {
		t.Errorf("adapter sent %+v", recorded)
	}
}

func TestCreateSetupKeyDecodesRecordedResponse(t *testing.T) {
	groups := []string{"chacbco6lnnbn6cg5s92"}
	attempt, err := PrepareOneOffSetupKey("mrsn-enroll-req-7f3a", 86400, groups)
	if err != nil {
		t.Fatal(err)
	}
	name := attempt.Name() // safe to persist before calling the client
	groups[0] = "caller-updated-group"
	created := strings.Replace(recordedCreatedSetupKey, "mrsn-enroll-req-7f3a", name, 1)
	s := &keyServer{
		afterStore: func(_ *keyServer, key map[string]any) {
			key["id"] = "chacbco6lnnbn6cg5s95"
		},
		postReply: created,
	}
	key, err := newKeyServer(t, s).CreateOneOffSetupKeyAttempt(context.Background(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	want := SetupKey{
		ID: "chacbco6lnnbn6cg5s95", Name: name, Key: "A616097E-FCF0-48FA-9354-CA4A61142761",
		Expires: time.Date(2026, time.December, 5, 8, 0, 0, 123456789, time.UTC), Type: "one-off", Valid: true,
		State: "valid", UsageLimit: 1, AutoGroups: []string{"chacbco6lnnbn6cg5s92"},
		UpdatedAt: time.Date(2026, time.December, 4, 8, 0, 0, 123456789, time.UTC),
	}
	if !reflect.DeepEqual(key, want) {
		t.Errorf("decoded\n%+v\nwant\n%+v", setupKeyFields(key), setupKeyFields(want))
	}
	if gets := s.requestsTo(http.MethodGet); !reflect.DeepEqual(gets, []string{"GET /api/setup-keys", "GET /api/setup-keys"}) {
		t.Errorf("adapter did not check inventory before and after creating: %v", gets)
	}
	stored := s.remaining()
	if len(stored) != 1 || stored[0]["name"] != name || !reflect.DeepEqual(stored[0]["auto_groups"], []string{"chacbco6lnnbn6cg5s92"}) {
		t.Error("request did not use the prepared attempt name and original group")
	}
}

func TestListSetupKeysDecodesRecordedResponse(t *testing.T) {
	// The list answers with a masked key and a server-computed state.
	c, _ := newReplayClient(t, map[string]replayReply{"GET /api/setup-keys": {body: recordedSetupKeys}})
	keys, err := c.ListSetupKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys", len(keys))
	}
	reusable, oneOff := keys[0], keys[1]
	if reusable.ID != "chacbco6lnnbn6cg5s97" || reusable.Key != "C0D42****" || reusable.Name != "Default key" ||
		reusable.Type != "reusable" || !reusable.Valid || reusable.State != "valid" ||
		reusable.UsedTimes != 3 || reusable.UsageLimit != 0 ||
		!reusable.Expires.Equal(time.Date(2027, time.January, 3, 8, 0, 0, 123456789, time.UTC)) ||
		!reusable.LastUsed.Equal(time.Date(2026, time.November, 20, 11, 30, 0, 0, time.UTC)) {
		t.Errorf("decoded %+v", setupKeyFields(reusable))
	}
	if oneOff.ID != "chacbco6lnnbn6cg5s98" || oneOff.Valid || oneOff.State != "overused" || oneOff.UsedTimes != 1 || oneOff.UsageLimit != 1 {
		t.Errorf("decoded %+v", setupKeyFields(oneOff))
	}
}

func TestDeleteOperationsConfirmAbsenceByID(t *testing.T) {
	const id = "chacbco6lnnbn6cg5s90"
	for _, operation := range []struct {
		collection, notFound string
		delete               func(*Client) error
	}{
		{"peers", "peer not found: " + id, func(c *Client) error { return c.DeletePeer(context.Background(), id) }},
		{"setup-keys", "setup key: " + id + " not found", func(c *Client) error { return c.DeleteSetupKey(context.Background(), id) }},
		{"policies", "policy: " + id + " not found", func(c *Client) error { return c.DeletePolicy(context.Background(), id) }},
	} {
		t.Run(operation.collection, func(t *testing.T) {
			path := "/api/" + operation.collection + "/" + id
			absent := replayReply{status: http.StatusNotFound, body: `{"message":"` + operation.notFound + `","code":404}`}
			for _, tc := range []struct {
				name       string
				del, get   replayReply
				wantAbsent bool
			}{
				{"confirmed delete", replayReply{body: `{}`}, absent, true},
				{"absence with response extension", replayReply{body: `{}`}, replayReply{status: http.StatusNotFound, body: `{"message":"` + operation.notFound + `","code":404,"metadata":{"request_id":"fixture"}}`}, true},
				{"idempotent retry", absent, absent, true},
				{"missing delete route", replayReply{status: http.StatusNotFound, body: `404 page not found`}, absent, true},
				{"repeated response field", replayReply{body: `{}`}, replayReply{status: http.StatusNotFound, body: `{"message":"` + operation.notFound + `","code":404,"code":404}`}, false},
				{"case-variant response field", replayReply{body: `{}`}, replayReply{status: http.StatusNotFound, body: `{"message":"` + operation.notFound + `","Message":"` + operation.notFound + `","code":404}`}, false},
				{"misspelled message field", absent, replayReply{status: http.StatusNotFound, body: `{"Message":"` + operation.notFound + `","code":404}`}, false},
				{"misspelled code field", absent, replayReply{status: http.StatusNotFound, body: `{"message":"` + operation.notFound + `","Code":404}`}, false},
				{"misleading success", replayReply{body: `<html>login</html>`}, replayReply{body: `{"id":"` + id + `"}`}, false},
				{"no content", replayReply{status: http.StatusNoContent}, replayReply{body: `{"id":"` + id + `"}`}, false},
				{"resource still exists", replayReply{body: `{}`}, replayReply{body: `{"id":"` + id + `"}`}, false},
				{"unproven read 404", absent, replayReply{status: http.StatusNotFound, body: `404 page not found`}, false},
				{"read denied", replayReply{body: `{}`}, replayReply{status: http.StatusForbidden}, false},
				{"read wrong ID", replayReply{body: `{}`}, replayReply{body: `{"id":"other-id"}`}, false},
				{"read ambiguous ID", replayReply{body: `{}`}, replayReply{body: `{"id":"` + id + `","ID":"` + id + `"}`}, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					c, sentLog := newReplayClient(t, map[string]replayReply{"DELETE " + path: tc.del, "GET " + path: tc.get})
					err := operation.delete(c)
					if tc.wantAbsent && err != nil || !tc.wantAbsent && !errors.Is(err, ErrDeleteUnconfirmed) {
						t.Errorf("delete error=%v, want confirmed absence=%t", err, tc.wantAbsent)
					}
					if tc.name == "read ambiguous ID" && err != nil && strings.Contains(err.Error(), "target still present") {
						t.Errorf("ambiguous identity does not establish presence: %v", err)
					}
					want := []sent{{method: http.MethodDelete, path: path, auth: "Token test-secret"}, {method: http.MethodGet, path: path, auth: "Token test-secret"}}
					if recorded := sentLog(); !reflect.DeepEqual(recorded, want) {
						t.Errorf("adapter sent %+v, want %+v", recorded, want)
					}
				})
			}
		})
	}
}

func TestDeleteRejectsIDsThatAreNotPlainIdentifiers(t *testing.T) {
	for name, del := range map[string]func(c *Client) error{
		"DeleteSetupKey": func(c *Client) error { return c.DeleteSetupKey(context.Background(), SetupKeyID("..")) },
		"DeletePolicy":   func(c *Client) error { return c.DeletePolicy(context.Background(), "a b") },
	} {
		t.Run(name, func(t *testing.T) {
			c, sentLog := newReplayClient(t, nil)
			if err := del(c); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("expected ErrInvalidConfig, got %v", err)
			}
			if recorded := sentLog(); len(recorded) != 0 {
				t.Errorf("unsafe ID reached the server: %+v", recorded)
			}
		})
	}
}

func TestDeletePeerDoesNotExposeErrorBodies(t *testing.T) {
	c, _ := newReplayClient(t, map[string]replayReply{
		"DELETE /api/peers/chacbco6lnnbn6cg5s90": {status: http.StatusNotFound, body: `{"message":"test-secret","code":404}`},
		"GET /api/peers/chacbco6lnnbn6cg5s90":    {status: http.StatusBadGateway, body: `proxy-metadata-sentinel`},
	})
	err := c.DeletePeer(context.Background(), "chacbco6lnnbn6cg5s90")
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("expected safe delete and verification status diagnostics, got %v", err)
	}
	for _, secret := range []string{"test-secret", "proxy-metadata-sentinel"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("delete error contains %q: %v", secret, err)
		}
	}
}

func TestListPoliciesDecodesRecordedResponse(t *testing.T) {
	c, _ := newReplayClient(t, map[string]replayReply{"GET /api/policies": {body: recordedPolicies}})
	policies, err := c.ListPolicies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Policy{
		{
			ID: "chacbco6lnnbn6cg5sa0", Name: "Default", Enabled: true,
			Description: "This is a default rule that allows connections between all the resources",
			Rules: []PolicyRule{{
				ID: "chacbco6lnnbn6cg5sa0", Name: "Default", Enabled: true, Action: "accept", Protocol: "all", Bidirectional: true,
				Description:  "This is a default rule that allows connections between all the resources",
				Sources:      []GroupMinimum{{ID: "chacbco6lnnbn6cg5s91", Name: "All", PeersCount: 2}},
				Destinations: []GroupMinimum{{ID: "chacbco6lnnbn6cg5s91", Name: "All", PeersCount: 2}},
			}},
		},
		{
			ID: "chacbco6lnnbn6cg5sa1", Name: "mrsn-admin-to-servers", Enabled: true,
			SourcePostureChecks: []string{"chacbco6lnnbn6cg5sb0"},
			Rules: []PolicyRule{
				{
					ID: "chacbco6lnnbn6cg5sa2", Name: "ssh", Enabled: true, Action: "accept", Protocol: "tcp",
					Ports:        []string{"22"},
					Sources:      []GroupMinimum{{ID: "chacbco6lnnbn6cg5sa3", Name: "mrsn-admins", PeersCount: 1}},
					Destinations: []GroupMinimum{{ID: "chacbco6lnnbn6cg5sa4", Name: "mrsn-servers", PeersCount: 4}},
				},
				{
					ID: "chacbco6lnnbn6cg5sa5", Name: "to-shared-subnet", Action: "accept", Protocol: "tcp",
					Description:         "reached over the egress gateway",
					PortRanges:          []PortRange{{Start: 8000, End: 8080}, {Start: 443, End: 443}},
					Sources:             []GroupMinimum{{ID: "chacbco6lnnbn6cg5sa3", Name: "mrsn-admins", PeersCount: 1}},
					DestinationResource: &Resource{ID: "chacbco6lnnbn6cg5sa6", Type: "subnet"},
				},
				{
					ID: "chacbco6lnnbn6cg5sa7", Name: "netbird-ssh", Enabled: true, Action: "accept", Protocol: "netbird-ssh",
					AuthorizedGroups: map[string][]string{"chacbco6lnnbn6cg5sa3": {"admin"}},
					Sources:          []GroupMinimum{{ID: "chacbco6lnnbn6cg5sa3", Name: "mrsn-admins", PeersCount: 1}},
					Destinations:     []GroupMinimum{{ID: "chacbco6lnnbn6cg5sa4", Name: "mrsn-servers", PeersCount: 4}},
				},
			},
		},
	}
	if !reflect.DeepEqual(policies, want) {
		t.Errorf("decoded\n%+v\nwant\n%+v", policies, want)
	}
}
