package main

import (
	"encoding/json"
	"errors"
	"flag"
	"strings"
	"time"

	"github.com/wmqfl861/MRSN861/internal/enrollment"
)

const enrollmentCommand = "mrsn enrollment list"

const enrollmentListUsage = "usage: mrsn enrollment list --enrollment-db enrollment.db [--device <device ID>]"

// enrollmentList prints every request of an enrollment database as JSON, the oldest first, and
// changes nothing. It reads the store the way the reconciliation does, through
// readEnrollmentRecords: opened to read, neither created nor upgraded, one state of it. It
// reads no credential.
//
// A request the reader refuses is listed with the reason, not left out: the listing shows what
// the store holds, and whether the store reconciles is for the reconciliation to say.
//
// Exit codes: 0 the store was listed, 2 a usage error or a store that cannot be read.
func enrollmentList(args []string, cmd command) int {
	var dbPath, device *string
	flags, code, goOn := newFlags(enrollmentCommand, enrollmentListUsage, args, cmd, func(flags *flag.FlagSet) {
		dbPath = flags.String("enrollment-db", "", "enrollment database of the enrollment service; it is read and not changed")
		device = flags.String("device", "", "list only the requests of this device")
	})
	if !goOn {
		return code
	}
	// The database is required, and an empty value is not a value.
	if strings.TrimSpace(*dbPath) == "" {
		return commandUsageError(cmd.stderr, enrollmentCommand, enrollmentListUsage, "--enrollment-db is required")
	}
	// A device that was passed and is blank would list nothing, and answer with an empty list
	// and exit 0: a script with an empty variable must be told, not answered.
	given := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "device" {
			given = true
		}
	})
	if given && strings.TrimSpace(*device) == "" {
		return commandUsageError(cmd.stderr, enrollmentCommand, enrollmentListUsage, "--device needs a device ID")
	}
	if flags.NArg() != 0 {
		return commandUsageError(cmd.stderr, enrollmentCommand, enrollmentListUsage, "takes no arguments")
	}
	records, err := readEnrollmentRecords(*dbPath)
	if err != nil {
		return inputError(cmd.stderr, "%v", err)
	}
	list := make([]listedRequest, 0, len(records))
	for _, r := range records {
		if *device != "" && r.DeviceID != *device {
			continue
		}
		list = append(list, listed(r))
	}
	encoder := json.NewEncoder(cmd.stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(list); err != nil {
		return inputError(cmd.stderr, "%s: could not write the listing", enrollmentCommand)
	}
	return 0
}

// listedRequest is a request of the store as the listing prints it: what the owner reads to
// decide about a device. The device public key is left out. The fingerprint is what the owner
// compares, and the key itself is no use to read. The token hash is written nowhere. A time or
// an actor of a transition the request never reached is left out.
type listedRequest struct {
	ID                  string            `json:"id"`
	Device              string            `json:"device"`
	Status              enrollment.Status `json:"status"`
	Label               string            `json:"label"`
	Region              string            `json:"region"`
	OS                  string            `json:"os"`
	Fingerprint         string            `json:"device_key_fingerprint"`
	RequestedRoles      []string          `json:"requested_roles"`
	ApprovedRoles       []string          `json:"approved_roles,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	ExpiresAt           time.Time         `json:"expires_at"`
	ApprovedAt          *time.Time        `json:"approved_at,omitempty"`
	ApprovedBy          string            `json:"approved_by,omitempty"`
	ConsumedAt          *time.Time        `json:"consumed_at,omitempty"`
	ActivatedAt         *time.Time        `json:"activated_at,omitempty"`
	RejectedAt          *time.Time        `json:"rejected_at,omitempty"`
	RejectedBy          string            `json:"rejected_by,omitempty"`
	RevokedAt           *time.Time        `json:"revoked_at,omitempty"`
	RevokedBy           string            `json:"revoked_by,omitempty"`
	SubstrateSetupKeyID string            `json:"substrate_setup_key_id,omitempty"`
	SubstratePeerID     string            `json:"substrate_peer_id,omitempty"`
	SubstrateCleanedAt  *time.Time        `json:"substrate_cleaned_at,omitempty"`
	Evidence            string            `json:"evidence"`
}

// listed is a request as the listing prints it. Evidence says whether the request is a record
// the enrollment lifecycle could have written, and if it is not, what is wrong with it.
func listed(r enrollment.Request) listedRequest {
	// A list of roles is printed as a list, also where a damaged record has none: whoever reads
	// the JSON reads one shape.
	roles := r.RequestedRoles
	if roles == nil {
		roles = []string{}
	}
	out := listedRequest{
		ID: r.ID, Device: r.DeviceID, Status: r.Status, Label: r.Label, Region: r.Region, OS: r.OS,
		Fingerprint: r.DeviceKeyFingerprint, RequestedRoles: roles, ApprovedRoles: r.ApprovedRoles,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		ApprovedAt: r.ApprovedAt, ApprovedBy: r.ApprovedBy, ConsumedAt: r.ConsumedAt, ActivatedAt: r.ActivatedAt,
		RejectedAt: r.RejectedAt, RejectedBy: r.RejectedBy, RevokedAt: r.RevokedAt, RevokedBy: r.RevokedBy,
		SubstrateSetupKeyID: r.SubstrateSetupKeyID, SubstratePeerID: r.SubstratePeerID, SubstrateCleanedAt: r.SubstrateCleanedAt,
		Evidence: "valid",
	}
	if err := enrollment.ValidRecord(r); err != nil {
		var refused *enrollment.InvalidRecord
		if errors.As(err, &refused) {
			out.Evidence = refused.Reason
		} else {
			out.Evidence = err.Error()
		}
	}
	return out
}
