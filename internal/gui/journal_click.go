package gui

import "time"

// logClickTracker is used exclusively on the UI thread. It never schedules a
// timer or delays selection. Only consecutive clicks on the same event count.
type logClickTracker struct {
	sequence uint64
	at       time.Time
	pending  bool
}

func (c *logClickTracker) reset() {
	*c = logClickTracker{}
}

func (c *logClickTracker) tap(sequence uint64, now time.Time, delay time.Duration) bool {
	elapsed := now.Sub(c.at)
	if c.pending && c.sequence == sequence && elapsed >= 0 && elapsed <= delay && delay > 0 {
		c.reset()
		return true
	}
	c.sequence = sequence
	c.at = now
	c.pending = true
	return false
}
