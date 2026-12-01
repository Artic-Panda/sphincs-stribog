package gui

import (
	"math"
	"testing"
)

func TestLogColumnWidths(t *testing.T) {
	minimum := logColumnWidths(0, 9)
	for _, tc := range []struct{ width, gap float32 }{
		{0, 9}, {500, 9}, {737, 9}, {850, 9}, {1200, 9}, {1900, 9}, {850, 4},
	} {
		got := logColumnWidths(tc.width, tc.gap)
		var total, minTotal float32
		for i, w := range got {
			if w < minimum[i]-0.001 {
				t.Fatalf("width %.0f: col %d below minimum: %v", tc.width, i, w)
			}
			total += w
			minTotal += minimum[i]
		}
		total += 6 * tc.gap
		minTotal += 6 * tc.gap
		want := max(tc.width, minTotal)
		if math.Abs(float64(total-want)) > 0.01 {
			t.Fatalf("width %.0f: allocated %v, want %v", tc.width, total, want)
		}
		if got[0] != minimum[0] || got[5] != minimum[5] {
			t.Fatal("numeric columns should remain compact")
		}
	}
}

func TestLogColumnWidthsResize(t *testing.T) {
	small := logColumnWidths(750, 9)
	large := logColumnWidths(1300, 9)
	for _, col := range []int{1, 2, 3, 4, 6} {
		if large[col] <= small[col] {
			t.Fatalf("column %d did not expand", col)
		}
	}
	if again := logColumnWidths(750, 9); again != small {
		t.Fatal("widths were not restored after shrinking")
	}
}
