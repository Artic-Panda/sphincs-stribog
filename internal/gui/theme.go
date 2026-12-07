package gui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

func rgb(v uint32) color.Color {
	return color.NRGBA{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v), A: 255}
}

var (
	bg       = rgb(0x0E1418)
	sidebar  = rgb(0x131C21)
	panel    = rgb(0x192429)
	border   = rgb(0x35454B)
	fg       = rgb(0xEFF7F5)
	muted    = rgb(0xADC0BE)
	accent   = rgb(0x8EE7CA)
	selected = rgb(0x203D3A)
	green    = rgb(0x34D399)
	red      = rgb(0xF87171)
)

type darkTheme struct{ fyne.Theme }

var _ fyne.Theme = (*darkTheme)(nil)

func (t *darkTheme) Color(n fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	switch n {
	case theme.ColorNameBackground:
		return bg
	case theme.ColorNameButton:
		return panel
	case theme.ColorNameDisabledButton:
		return sidebar
	case theme.ColorNameDisabled:
		return muted
	case theme.ColorNameForeground:
		return fg
	case theme.ColorNameForegroundOnPrimary:
		return rgb(0x102723)
	case theme.ColorNameForegroundOnError, theme.ColorNameForegroundOnSuccess, theme.ColorNameForegroundOnWarning:
		return bg
	case theme.ColorNamePrimary:
		return accent
	case theme.ColorNameFocus:
		return accent
	case theme.ColorNameSelection:
		return rgb(0x31564D)
	case theme.ColorNameInputBackground:
		return sidebar
	case theme.ColorNameInputBorder, theme.ColorNameSeparator:
		return border
	case theme.ColorNameHeaderBackground, theme.ColorNameMenuBackground, theme.ColorNameOverlayBackground:
		return panel
	case theme.ColorNamePlaceHolder:
		return muted
	case theme.ColorNameHover:
		return color.NRGBA{R: 142, G: 231, B: 202, A: 28}
	case theme.ColorNamePressed:
		return color.NRGBA{R: 142, G: 231, B: 202, A: 58}
	case theme.ColorNameSuccess:
		return green
	case theme.ColorNameError:
		return red
	case theme.ColorNameWarning:
		return rgb(0xFBBF24)
	case theme.ColorNameHyperlink:
		return accent
	}
	return t.Theme.Color(n, theme.VariantDark)
}
func (t *darkTheme) Size(n fyne.ThemeSizeName) float32 {
	switch n {
	case theme.SizeNamePadding:
		return 9
	case theme.SizeNameInnerPadding:
		return 11
	case theme.SizeNameInputRadius, theme.SizeNameSelectionRadius:
		return 10
	case theme.SizeNameText:
		return 14
	case theme.SizeNameCaptionText:
		return 12
	case theme.SizeNameHeadingText:
		return 24
	case theme.SizeNameSubHeadingText:
		return 17
	}
	return t.Theme.Size(n)
}
