package gui

// logColumnWidths allocates the available width to the seven journal columns.
// Below the minimum total width the table can scroll horizontally instead of
// squeezing the text into unreadable cells. The gap is supplied by the theme.
func logColumnWidths(available, gap float32) [7]float32 {
	widths := [7]float32{58, 125, 120, 112, 112, 64, 92}
	weights := [7]float32{0, 0.23, 0.22, 0.16, 0.23, 0, 0.16}
	budget := available - gap*float32(len(widths)-1)
	var minimum float32
	for _, w := range widths {
		minimum += w
	}
	if budget <= minimum {
		return widths
	}
	extra := budget - minimum
	var used float32
	for i := 0; i < len(widths)-1; i++ {
		widths[i] += extra * weights[i]
		used += widths[i]
	}
	// Assign rounding residue to the last column to avoid overflow.
	widths[len(widths)-1] = budget - used
	return widths
}
