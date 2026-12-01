package gui

import (
	"testing"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
)

func TestJournalFilter(t *testing.T) {
	entries := []audit.Entry{
		{EntryData: audit.EntryData{Sequence: 1, Timestamp: "2026-11-28T10:00:00Z", Operation: audit.OpSign, Result: audit.ResultSuccess, KeyID: "abcd1234"}},
		{EntryData: audit.EntryData{Sequence: 2, Timestamp: "2026-12-01T10:00:00Z", Operation: audit.OpSign, Result: audit.ResultDenied, Reason: audit.ReasonAuthentication}},
		{EntryData: audit.EntryData{Sequence: 3, Timestamp: "2026-12-01T12:00:00Z", Operation: audit.OpVerify, Result: audit.ResultInvalid, Reason: audit.ReasonInvalidSig}, Hash: "deadbeef"},
	}
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		filter logFilter
		want   []uint64
	}{
		{"NewestFirst", logFilter{}, []uint64{3, 2, 1}},
		{"Operation", logFilter{operation: audit.OpSign}, []uint64{2, 1}},
		{"Result", logFilter{result: audit.ResultInvalid}, []uint64{3}},
		{"Combined", logFilter{operation: audit.OpSign, result: audit.ResultDenied, since: since}, []uint64{2}},
		{"Period", logFilter{since: since}, []uint64{3, 2}},
		{"KeyID", logFilter{query: "ABCD"}, []uint64{1}},
		{"Reason", logFilter{query: "пароль"}, []uint64{2}},
		{"Hash", logFilter{query: "deadbeef"}, []uint64{3}},
		{"Sequence", logFilter{query: "#2"}, []uint64{2}},
		{"Empty", logFilter{operation: audit.OpKeygen}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := filterLog(entries, tc.filter)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d entries, want %d", len(got), len(tc.want))
			}
			for i, e := range got {
				if e.Sequence != tc.want[i] {
					t.Fatalf("sequence %d, want %d", e.Sequence, tc.want[i])
				}
			}
		})
	}
	if entries[0].Sequence != 1 {
		t.Fatal("source order was modified")
	}
}
func TestJournalPagination(t *testing.T) {
	tests := []struct{ count, size, index, start, end, page, pages int }{
		{0, 10, 0, 0, 0, 0, 1}, {1, 10, 0, 0, 1, 0, 1}, {20, 10, 0, 0, 10, 0, 2}, {20, 10, 2, 10, 20, 1, 2}, {23, 10, 1, 10, 20, 1, 3}, {23, 10, 2, 20, 23, 2, 3}, {23, 10, 99, 20, 23, 2, 3}, {23, 10, -1, 0, 10, 0, 3}, {23, 50, 2, 0, 23, 0, 1},
	}
	for _, tc := range tests {
		a, b, c, d := logPageBounds(tc.count, tc.size, tc.index)
		if a != tc.start || b != tc.end || c != tc.page || d != tc.pages {
			t.Errorf("%+v: got %d,%d,%d,%d", tc, a, b, c, d)
		}
	}
}
func TestJournalPeriod(t *testing.T) {
	loc := time.FixedZone("test", 3*3600)
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, loc)
	if !logSince(logToday, now).Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, loc)) {
		t.Fatal("wrong local midnight")
	}
	if !logSince(logWeek, now).Equal(now.Add(-168 * time.Hour)) {
		t.Fatal("wrong week")
	}
	if !logSince(logAllTime, now).IsZero() {
		t.Fatal("unexpected all-time limit")
	}
}
