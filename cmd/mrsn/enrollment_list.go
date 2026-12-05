package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// The store is read whole before a line is printed: a store that cannot be read completely
	// is an error and never a shorter list. The listing grows with what is listed.
	var list []listedRequest
	for _, r := range records {
		if *device != "" && r.DeviceID != *device {
			continue
		}
		list = append(list, listed(r))
	}
	out, err := renderListing(list)
	if err != nil {
		return inputError(cmd.stderr, "%s: could not write the listing: %v", enrollmentCommand, err)
	}
	if _, err := cmd.stdout.Write(out); err != nil {
		return inputError(cmd.stderr, "%s: could not write the listing: %v", enrollmentCommand, err)
	}
	return 0
}

// listedRequest is a request of the store as the listing prints it: what the owner reads to
// decide about a device. The device public key is left out. The fingerprint is what the owner
// compares, and the key itself is no use to read. The token hash is written nowhere.
//
// Every field is shown as the store holds it. An actor is printed because the record names one,
// not because a transition happened: to conclude that one did, read the status and the time of
// it. A time or an actor that is not on the record is left out.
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
	ApprovedAt          *shownTime        `json:"approved_at,omitempty"`
	ApprovedBy          string            `json:"approved_by,omitempty"`
	ConsumedAt          *shownTime        `json:"consumed_at,omitempty"`
	ActivatedAt         *shownTime        `json:"activated_at,omitempty"`
	RejectedAt          *shownTime        `json:"rejected_at,omitempty"`
	RejectedBy          string            `json:"rejected_by,omitempty"`
	RevokedAt           *shownTime        `json:"revoked_at,omitempty"`
	RevokedBy           string            `json:"revoked_by,omitempty"`
	SubstrateSetupKeyID string            `json:"substrate_setup_key_id,omitempty"`
	SubstratePeerID     string            `json:"substrate_peer_id,omitempty"`
	SubstrateCleanedAt  *shownTime        `json:"substrate_cleaned_at,omitempty"`
	Evidence            string            `json:"evidence"`
}

// shownTime is the time of a transition as the listing prints it. A time that JSON writes is
// written as JSON writes it, in RFC 3339. A time that JSON reads and refuses to write is
// written as text instead: a damaged record can carry a time with an offset of 24 hours. Such
// a time is not left out, and does not take the rest of the listing with it.
type shownTime time.Time

func (t shownTime) MarshalJSON() ([]byte, error) {
	if b, err := time.Time(t).MarshalJSON(); err == nil {
		return b, nil
	}
	return json.Marshal(time.Time(t).String())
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
		SubstrateSetupKeyID: r.SubstrateSetupKeyID, SubstratePeerID: r.SubstratePeerID,
		Evidence: "valid",
	}
	for _, t := range []struct {
		at   *time.Time
		show **shownTime
	}{
		{r.ApprovedAt, &out.ApprovedAt}, {r.ConsumedAt, &out.ConsumedAt}, {r.ActivatedAt, &out.ActivatedAt},
		{r.RejectedAt, &out.RejectedAt}, {r.RevokedAt, &out.RevokedAt}, {r.SubstrateCleanedAt, &out.SubstrateCleanedAt},
	} {
		if t.at != nil {
			shown := shownTime(*t.at)
			*t.show = &shown
		}
	}
	out.ApprovedBy, out.RejectedBy, out.RevokedBy = r.ApprovedBy, r.RejectedBy, r.RevokedBy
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

// renderListing is the listing as the command prints it: an indented JSON array, an entry a
// request, an empty array for none. The entries are encoded one at a time, so that the whole of
// it is never held twice, and nothing is printed unless all of them can be. What would not
// print is an escape in every entry.
func renderListing(list []listedRequest) ([]byte, error) {
	if len(list) == 0 {
		return []byte("[]\n"), nil
	}
	var out bytes.Buffer
	out.WriteString("[\n")
	for i := range list {
		if i > 0 {
			out.WriteString(",\n")
		}
		entry, err := renderEntry(list[i])
		if err != nil {
			return nil, err
		}
		out.Write(entry)
	}
	out.WriteString("\n]\n")
	return out.Bytes(), nil
}

// renderEntry is one request as an element of the listing: encoded by encoding/json and
// indented, with every character that would not print written as an escape, and indented once
// more to sit inside the array.
func renderEntry(r listedRequest) ([]byte, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(r); err != nil {
		return nil, err
	}
	entry := bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))
	entry = escapeWhatWouldNotPrint(entry)
	entry = bytes.ReplaceAll(entry, []byte("\n"), []byte("\n  "))
	return append([]byte("  "), entry...), nil
}

// escapeWhatWouldNotPrint is JSON as it was encoded, with every character inside a string that
// would not print written as a \u escape.
//
// The label, the region and the OS of a request are what the device said when it asked to
// enroll, and a device is not trusted. encoding/json escapes the control characters of ASCII,
// and leaves the rest as it is: DEL, the controls of the upper range, the characters that
// override the direction of text. In a terminal or a log viewer that honours them, the
// description the owner reads would not be the one the store holds. A character that would not
// print, in the sense of strconv.IsPrint, is escaped; read back, the string is what it was.
//
// Outside a string there is nothing to escape: the encoder's punctuation is printable, and the
// line breaks of the indentation are left as they are.
func escapeWhatWouldNotPrint(encoded []byte) []byte {
	out := make([]byte, 0, len(encoded))
	inString := false
	for i := 0; i < len(encoded); {
		c := encoded[i]
		if !inString {
			out = append(out, c)
			i++
			inString = c == '"'
			continue
		}
		if c == '"' {
			out = append(out, c)
			i++
			inString = false
			continue
		}
		// An escape the encoder wrote is copied as it is, with the character after it.
		if c == '\\' {
			out = append(out, c)
			i++
			if i < len(encoded) {
				out = append(out, encoded[i])
				i++
			}
			continue
		}
		r, size := utf8.DecodeRune(encoded[i:])
		if strconv.IsPrint(r) {
			out = append(out, encoded[i:i+size]...)
		} else if r > 0xFFFF {
			r -= 0x10000
			out = append(out, []byte(fmt.Sprintf(`\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF)))...)
		} else {
			out = append(out, []byte(fmt.Sprintf(`\u%04x`, r))...)
		}
		i += size
	}
	return out
}
