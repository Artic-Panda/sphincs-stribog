package gui

import (
	"testing"

	"fyne.io/fyne/v2"
)

func TestLogTableCellClicks(t *testing.T) {
	var selected int
	c := &logTableCell{action: func() { selected++ }}
	if _, ok := any(c).(fyne.DoubleTappable); ok {
		t.Fatal("native double-tap detection would delay single clicks")
	}
	c.Tapped(nil)
	if selected != 1 {
		t.Fatal("single click must select immediately")
	}
	c.Tapped(nil)
	if selected != 2 {
		t.Fatal("second click must be delivered immediately")
	}
	c.action = nil
	c.Tapped(nil)
	if selected != 2 {
		t.Fatal("inactive cell must not trigger an action")
	}
	var recycled bool
	c.action = func() { recycled = true }
	c.Tapped(nil)
	if !recycled || selected != 2 {
		t.Fatal("recycled cell invoked the old event action")
	}
}
