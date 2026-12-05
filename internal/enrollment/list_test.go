package enrollment

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// listed is what List must return for these rows: every request, the oldest first, and two
// created at the same instant by ID.
func listedRequests(now time.Time) []Request {
	a := testRequest("a", StatusActive)
	b := testRequest("b", StatusPending)
	c := testRequest("c", StatusRevoked)
	d := testRequest("d", StatusExpired)
	a.CreatedAt, b.CreatedAt = now, now.Add(time.Minute)
	c.CreatedAt, d.CreatedAt = now.Add(2*time.Minute), now.Add(2*time.Minute)
	return []Request{a, b, c, d}
}

func assertListed(t *testing.T, got []Request, err error, store Lister, want []Request) {
	t.Helper()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("List returned %d requests, want %d", len(got), len(want))
	}
	for i, r := range want {
		authoritative, err := store.Get(r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got[i].ID != r.ID {
			t.Fatalf("position %d: got %s, want %s", i, got[i].ID, r.ID)
		}
		assertSameRequest(t, got[i], authoritative)
	}
}

// A request that was changed after it was created is listed as it is now, not as it was
// created.
func assertListSeesChanges(t *testing.T, store Lister) {
	t.Helper()
	current, err := store.Get("b")
	if err != nil {
		t.Fatal(err)
	}
	current.Status = StatusRejected
	if err := store.CompareAndSwap("b", StatusPending, current); err != nil {
		t.Fatal(err)
	}
	got, err := store.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 4 || got[1].ID != "b" || got[1].Status != StatusRejected {
		t.Errorf("the request must be listed with its current status: %+v", got)
	}
}

func TestSQLiteStoreListReturnsEveryRequestOldestFirst(t *testing.T) {
	store, db := newSQLiteStore(t)
	defer db.Close()
	// Created out of order, so that the order of List is not the order of insertion.
	want := listedRequests(testNow())
	for _, r := range []Request{want[2], want[0], want[3], want[1]} {
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.List()
	assertListed(t, got, err, store, want)
	assertListSeesChanges(t, store)

	// A row that Get refuses is an error, not a request left out of the list: a reconciliation
	// must not pass on a store it could not read completely.
	execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET status='BOGUS' WHERE id='b'`)
	if got, err := store.List(); err == nil || !strings.Contains(err.Error(), `enrollment request "b":`) || got != nil {
		t.Errorf("a row Get refuses: want an error naming the row and no list, got %v, %v", got, err)
	}
}

// The ID of a damaged row is not text anyone would write. It is named quoted, so that a line
// break in it does not break the line of the diagnostic.
func TestSQLiteStoreListNamesADamagedRowQuoted(t *testing.T) {
	store, db := newSQLiteStore(t)
	defer db.Close()
	for _, r := range listedRequests(testNow()) {
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	execSQLiteFixture(t, db, `UPDATE mrsn_enrollment_requests SET id = char(10) || 'c' WHERE id='c'`)
	got, err := store.List()
	if err == nil || got != nil || err.Error() != `enrollment request "\nc": stored enrollment payload does not belong to id "\nc"` {
		t.Errorf("a row whose ID has a line break: want one line that names it quoted, got %q, %v", err, got)
	}
}

func TestSQLiteStoreListOnAnEmptyStore(t *testing.T) {
	store, db := newSQLiteStore(t)
	defer db.Close()
	got, err := store.List()
	if err != nil || len(got) != 0 {
		t.Fatalf("want no request and no error, got %d, %v", len(got), err)
	}
}

func TestMemoryStoreListReturnsEveryRequestOldestFirst(t *testing.T) {
	store := NewMemoryStore()
	want := listedRequests(testNow())
	for _, r := range []Request{want[3], want[1], want[2], want[0]} {
		if err := store.Create(r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.List()
	assertListed(t, got, err, store, want)
	assertListSeesChanges(t, store)

	empty, err := NewMemoryStore().List()
	if err != nil || len(empty) != 0 {
		t.Fatalf("an empty store: want no request and no error, got %d, %v", len(empty), err)
	}
}

// Both stores list the same requests in the same order, whatever they were created in.
func TestBothStoresListAlike(t *testing.T) {
	memory := NewMemoryStore()
	sqlite, db := newSQLiteStore(t)
	defer db.Close()
	want := listedRequests(testNow())
	for _, r := range []Request{want[1], want[3], want[0], want[2]} {
		for _, store := range []Store{memory, sqlite} {
			if err := store.Create(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	fromMemory, err := memory.List()
	if err != nil {
		t.Fatal(err)
	}
	fromSQLite, err := sqlite.List()
	if err != nil {
		t.Fatal(err)
	}
	var memoryIDs, sqliteIDs []string
	for _, r := range fromMemory {
		memoryIDs = append(memoryIDs, r.ID)
	}
	for _, r := range fromSQLite {
		sqliteIDs = append(sqliteIDs, r.ID)
	}
	if !slices.Equal(memoryIDs, sqliteIDs) {
		t.Errorf("the two stores disagree: memory %v, sqlite %v", memoryIDs, sqliteIDs)
	}
}
