package enrollment

import "testing"

func TestSQLiteStoreRequiresDatabase(t *testing.T) {
	if _, err := NewSQLiteStore(nil); err == nil {
		t.Fatal("expected nil database to be rejected")
	}
}
