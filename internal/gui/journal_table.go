package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// logTableLayout receives the actual size of the central area from Fyne,
// including on window resize. It keeps the table's own scrolling and headers.
type logTableLayout struct{}

var _ fyne.Layout = logTableLayout{}

func (logTableLayout) MinSize(objects []fyne.CanvasObject) fyne.Size {
	if len(objects) == 0 {
		return fyne.Size{}
	}
	return objects[0].MinSize()
}

func (logTableLayout) Layout(objects []fyne.CanvasObject, size fyne.Size) {
	if len(objects) == 0 {
		return
	}
	table := objects[0].(*widget.Table)
	gap := table.Theme().Size(theme.SizeNamePadding)
	widths := logColumnWidths(size.Width, gap)
	for col, width := range widths {
		table.SetColumnWidth(col, width)
	}
	table.Move(fyne.NewPos(0, 0))
	table.Resize(size)
}

// Each recycled table cell handles immediate taps. Double-click detection
// belongs to the page, keyed by event sequence, not by recycled cell identity.
type logTableCell struct {
	widget.BaseWidget
	label  *widget.Label
	action func()
}

var _ fyne.Tappable = (*logTableCell)(nil)
var _ desktop.Cursorable = (*logTableCell)(nil)

func newLogTableCell() *logTableCell {
	label := widget.NewLabel(" ")
	label.SizeName = theme.SizeNameCaptionText
	label.Truncation = fyne.TextTruncateEllipsis
	cell := &logTableCell{label: label}
	cell.ExtendBaseWidget(cell)
	return cell
}

func (c *logTableCell) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(c.label)
}

func (c *logTableCell) Tapped(*fyne.PointEvent) {
	if c.action != nil {
		c.action()
	}
}

func (c *logTableCell) Cursor() desktop.Cursor {
	return desktop.PointerCursor
}
