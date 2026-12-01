package gui

import (
	"testing"
	"time"
)

func TestLogClickTracker(t *testing.T) {
	const delay = 400 * time.Millisecond
	now := time.Unix(100, 0)
	var c logClickTracker
	if c.tap(1, now, delay) {
		t.Fatal("first tap opened details")
	}
	if !c.tap(1, now.Add(100*time.Millisecond), delay) {
		t.Fatal("second tap on the same event did not open details")
	}
	if c.tap(1, now.Add(200*time.Millisecond), delay) {
		t.Fatal("third tap opened details again")
	}
	c.reset()
	if c.tap(1, now, delay) || c.tap(2, now.Add(100*time.Millisecond), delay) {
		t.Fatal("different events counted as a double click")
	}
	if !c.tap(2, now.Add(200*time.Millisecond), delay) {
		t.Fatal("second tap on new event not recognized")
	}
	c.reset()
	if c.tap(1, now, delay) || c.tap(1, now.Add(delay+time.Millisecond), delay) {
		t.Fatal("slow clicks counted as double click")
	}
	c.reset()
	c.tap(1, now, delay)
	c.reset()
	if c.tap(1, now.Add(time.Millisecond), delay) {
		t.Fatal("reset did not discard previous click")
	}
}
