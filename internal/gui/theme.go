package gui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
	"image/color"
)

func rgb(v uint32) color.Color {
	return color.NRGBA{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v), A: 255}
}

var (
	bg      = rgb(0x0B1120)
	sidebar = rgb(0x111827)
	panel   = rgb(0x172338)
	border  = rgb(0x29364A)
	fg      = rgb(0xF1F5F9)
	muted   = rgb(0x94A3B8)
	accent  = rgb(0x60A5FA)
	green   = rgb(0x34D399)
	red     = rgb(0xF87171)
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
		return color.White
	case theme.ColorNameForegroundOnError, theme.ColorNameForegroundOnSuccess, theme.ColorNameForegroundOnWarning:
		return bg
	case theme.ColorNamePrimary:
		return rgb(0x2454A3)
	case theme.ColorNameFocus:
		return accent
	case theme.ColorNameSelection:
		return rgb(0x24446C)
	case theme.ColorNameInputBackground:
		return sidebar
	case theme.ColorNameInputBorder, theme.ColorNameSeparator:
		return border
	case theme.ColorNameHeaderBackground, theme.ColorNameMenuBackground, theme.ColorNameOverlayBackground:
		return panel
	case theme.ColorNamePlaceHolder:
		return muted
	case theme.ColorNameHover:
		return color.NRGBA{R: 96, G: 165, B: 250, A: 26}
	case theme.ColorNamePressed:
		return color.NRGBA{R: 96, G: 165, B: 250, A: 60}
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
		return 8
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
