package gui

import (
	"errors"
	"fmt"
	"image/color"
	"path/filepath"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/appdata"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/service"
)

const (
	AppName = "SPX Стрибог — Электронная подпись"
	AppID   = "ru.cdt.spx.v6"
)

type desktopUI struct {
	window                 fyne.Window
	body                   *fyne.Container
	status                 *widget.Label
	progress               *widget.ProgressBarInfinite
	nav                    []*widget.Button
	pages                  []fyne.CanvasObject
	actions                []*widget.Button
	busy                   bool
	journalPath, trustPath string
	refreshTrusted         func()
	refreshJournal         func()
}
type outcome struct {
	text         string
	err          error
	warning      bool
	entries      []string
	keyID        string
	auditEntries []audit.Entry
}

func Run() {
	a := app.NewWithID(AppID)
	a.Settings().SetTheme(&darkTheme{Theme: theme.DarkTheme()})
	w := a.NewWindow(AppName)
	u := &desktopUI{window: w}
	paths, err := appdata.Resolve()
	if err != nil {
		w.SetContent(widget.NewLabel(err.Error()))
		w.ShowAndRun()
		return
	}
	u.journalPath, u.trustPath = paths.Journal, paths.Trusted
	w.SetContent(u.shell())
	w.Resize(fyne.NewSize(1200, 800))
	w.CenterOnScreen()
	w.SetCloseIntercept(func() {
		if u.busy {
			dialog.ShowInformation("Операция выполняется", "Дождитесь завершения текущей операции.", w)
			return
		}
		w.Close()
	})
	w.ShowAndRun()
}
func textLine(s string, c color.Color, size float32, bold bool) *canvas.Text {
	t := canvas.NewText(s, c)
	t.TextSize = size
	t.TextStyle = fyne.TextStyle{Bold: bold}
	return t
}
func note(s string) *widget.Label { l := widget.NewLabel(s); l.Wrapping = fyne.TextWrapWord; return l }

func inset(top, right, bottom, left float32, content fyne.CanvasObject) fyne.CanvasObject {
	return container.New(layout.NewCustomPaddedLayout(top, bottom, left, right), content)
}

func surface(fill, stroke color.Color, radius float32, content fyne.CanvasObject) fyne.CanvasObject {
	r := canvas.NewRectangle(fill)
	r.CornerRadius = radius
	r.StrokeColor = stroke
	r.StrokeWidth = 1
	return container.NewStack(r, content)
}

func card(objects ...fyne.CanvasObject) fyne.CanvasObject {
	return surface(panel, border, 16, inset(16, 20, 16, 20, container.NewVBox(objects...)))
}
func page(title, subtitle string, items ...fyne.CanvasObject) fyne.CanvasObject {
	all := []fyne.CanvasObject{pageHeading(title, subtitle)}
	all = append(all, items...)
	return container.NewVScroll(inset(24, 28, 24, 28, container.NewVBox(all...)))
}

func pageHeading(title, subtitle string) fyne.CanvasObject {
	description := note(subtitle)
	description.Importance = widget.LowImportance
	return inset(0, 0, 8, 0, container.NewVBox(textLine(title, fg, 31, true), description))
}

func (u *desktopUI) shell() fyne.CanvasObject {
	u.body = container.NewStack()
	names := []string{"Главная", "Генерация ключей", "Подписание", "Проверка", "Доверенные ключи", "Журнал событий", "Исследование"}
	icons := []fyne.Resource{theme.HomeIcon(), theme.AccountIcon(), theme.DocumentCreateIcon(), theme.ConfirmIcon(), theme.FolderIcon(), theme.ListIcon(), theme.InfoIcon()}
	mark := surface(selected, selected, 12, inset(0, 11, 0, 11, container.NewCenter(textLine("SPX", accent, 16, true))))
	brand := container.NewHBox(mark, container.NewVBox(textLine("Стрибог", fg, 21, true), textLine("Электронная подпись", muted, 12, false)))
	navItems := []fyne.CanvasObject{inset(5, 0, 13, 0, brand)}
	for i, n := range names {
		idx := i
		b := widget.NewButtonWithIcon(n, icons[i], func() { u.selectPage(idx) })
		b.Alignment = widget.ButtonAlignLeading
		b.Importance = widget.LowImportance
		u.nav = append(u.nav, b)
		navItems = append(navItems, b)
	}
	u.pages = []fyne.CanvasObject{u.homePage(), u.keysPage(), u.signPage(), u.verifyPage(), u.trustedPage(), u.journalPage(), u.researchPage()}
	sideBG := canvas.NewRectangle(sidebar)
	sideBG.SetMinSize(fyne.NewSize(232, 0))
	sideBottom := container.NewVBox(widget.NewSeparator(), inset(4, 4, 0, 4, textLine("ООО «ЦДТ»", muted, 13, true)))
	sideContent := container.NewBorder(nil, sideBottom, nil, nil, container.NewVScroll(container.NewVBox(navItems...)))
	side := container.NewStack(sideBG, inset(15, 13, 13, 13, sideContent))
	u.status = widget.NewLabel("Готов к работе")
	u.status.SizeName = theme.SizeNameCaptionText
	u.progress = widget.NewProgressBarInfinite()
	u.progress.Hide()
	footerContent := container.NewBorder(nil, nil, u.status, textLine("SPX Стрибог · V6", muted, 12, true), u.progress)
	footer := container.NewStack(canvas.NewRectangle(sidebar), inset(3, 16, 3, 16, footerContent))
	u.selectPage(0)
	return container.NewBorder(nil, footer, side, nil, u.body)
}
func (u *desktopUI) selectPage(i int) {
	if u.busy {
		return
	}
	u.body.Objects = []fyne.CanvasObject{u.pages[i]}
	u.body.Refresh()
	for j, b := range u.nav {
		b.Importance = widget.LowImportance
		if i == j {
			b.Importance = widget.HighImportance
		}
		b.Refresh()
	}
	if i == 4 && u.refreshTrusted != nil {
		u.refreshTrusted()
	}
	if i == 5 && u.refreshJournal != nil {
		u.refreshJournal()
	}
}
func (u *desktopUI) action(label string, icon fyne.Resource, f func()) *widget.Button {
	b := widget.NewButtonWithIcon(label, icon, f)
	b.Importance = widget.HighImportance
	u.actions = append(u.actions, b)
	return b
}

// Only the Fyne event goroutine reads or changes UI state.
func (u *desktopUI) run(label string, result *widget.Label, task func() outcome, after func(outcome)) {
	if u.busy {
		return
	}
	u.busy = true
	u.status.Importance = widget.MediumImportance
	u.status.SetText(label + "…")
	result.Importance = widget.MediumImportance
	result.SetText("Выполняется…")
	for _, b := range u.actions {
		b.Disable()
	}
	for _, b := range u.nav {
		b.Disable()
	}
	u.progress.Show()
	u.progress.Start()
	go func() {
		start := time.Now()
		r := task()
		elapsed := time.Since(start).Round(time.Millisecond)
		fyne.Do(func() {
			u.busy = false
			u.progress.Stop()
			u.progress.Hide()
			for _, b := range u.actions {
				b.Enable()
			}
			for _, b := range u.nav {
				b.Enable()
			}
			switch {
			case r.err != nil:
				result.Importance = widget.DangerImportance
				u.status.Importance = widget.DangerImportance
				message := "Ошибка: " + r.err.Error()
				if r.text != "" && r.keyID != "" {
					message = r.text + "\n" + message
				}
				result.SetText(message)
				u.status.SetText("Ошибка операции")
			case r.warning:
				result.Importance = widget.WarningImportance
				u.status.Importance = widget.WarningImportance
				result.SetText(r.text + "\nВремя: " + elapsed.String())
				u.status.SetText("Операция завершена с предупреждением")
			default:
				result.SetText(r.text + "\nВремя: " + elapsed.String())
				u.status.SetText("Операция завершена")
			}
			if after != nil {
				after(r)
			}
		})
	}()
}
func (u *desktopUI) withService(f func(*service.AuditedService) outcome) (r outcome) {
	svc, err := service.OpenAudited(cryptoengine.DefaultWorkers, u.journalPath)
	if err != nil {
		return outcome{err: err}
	}
	defer func() {
		if err := svc.Close(); err != nil {
			r.err = errors.Join(r.err, fmt.Errorf("закрытие журнала; операция могла завершиться: %w", err))
		}
	}()
	return f(svc)
}
func (u *desktopUI) fileField(hint string) (*widget.Entry, fyne.CanvasObject) {
	e := widget.NewEntry()
	e.SetPlaceHolder(hint)
	b := widget.NewButtonWithIcon("Обзор", theme.FolderOpenIcon(), func() {
		dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
			if err != nil {
				dialog.ShowError(err, u.window)
				return
			}
			if r == nil {
				return
			}
			uri := r.URI()
			closeErr := r.Close()
			if closeErr != nil {
				dialog.ShowError(closeErr, u.window)
				return
			}
			if uri.Scheme() != "file" {
				dialog.ShowInformation("Файл", "Выберите локальный файл.", u.window)
				return
			}
			e.SetText(filepath.FromSlash(uri.Path()))
		}, u.window).Show()
	})
	u.actions = append(u.actions, b)
	return e, container.NewBorder(nil, nil, nil, b, e)
}
func (u *desktopUI) folderField(hint string) (*widget.Entry, fyne.CanvasObject) {
	e := widget.NewEntry()
	e.SetPlaceHolder(hint)
	b := widget.NewButtonWithIcon("Обзор", theme.FolderOpenIcon(), func() {
		dialog.NewFolderOpen(func(uri fyne.ListableURI, err error) {
			if err != nil {
				dialog.ShowError(err, u.window)
				return
			}
			if uri == nil {
				return
			}
			if uri.Scheme() == "file" {
				e.SetText(filepath.FromSlash(uri.Path()))
			}
		}, u.window).Show()
	})
	u.actions = append(u.actions, b)
	return e, container.NewBorder(nil, nil, nil, b, e)
}
func field(title string, item fyne.CanvasObject) fyne.CanvasObject {
	return container.NewVBox(textLine(title, muted, 13, true), item)
}
func (u *desktopUI) homePage() fyne.CanvasObject {
	quick := func(title, description string, icon fyne.Resource, index int) fyne.CanvasObject {
		b := widget.NewButtonWithIcon(title, icon, func() { u.selectPage(index) })
		b.Alignment = widget.ButtonAlignLeading
		b.Importance = widget.LowImportance
		u.actions = append(u.actions, b)
		detail := note(description)
		detail.Importance = widget.LowImportance
		return card(b, detail)
	}
	sign := u.action("Подписать документ", theme.DocumentCreateIcon(), func() { u.selectPage(2) })
	verify := widget.NewButtonWithIcon("Проверить подпись", theme.ConfirmIcon(), func() { u.selectPage(3) })
	u.actions = append(u.actions, verify)
	hero := surface(selected, rgb(0x385753), 20,
		inset(27, 24, 27, 24, container.NewVBox(
			textLine("SPHINCS+ / Стрибог-512", accent, 14, true),
			textLine("Электронная подпись", fg, 36, true),
			note("Создавайте отсоединённые подписи и проверяйте целостность документов."),
			inset(10, 0, 0, 0, formActions(sign, verify)),
		)))
	return container.NewVScroll(inset(24, 28, 24, 28, container.NewVBox(
		hero,
		inset(12, 0, 0, 0, textLine("Ключи и журнал", fg, 19, true)),
		container.NewGridWithColumns(2,
			quick("Новая ключевая пара", "Создать открытый ключ и защитить закрытый ключ паролем.", theme.AccountIcon(), 1),
			quick("Доверенные ключи", "Импортировать открытый ключ или просмотреть хранилище.", theme.FolderOpenIcon(), 4),
			quick("Журнал событий", "Найти операцию и открыть её подробности.", theme.ListIcon(), 5),
			quick("Исследование", "Посмотреть результаты измерений и параметры алгоритма.", theme.InfoIcon(), 6),
		),
		card(textLine("Совместимость с V4", fg, 16, true),
			note("Для V6 создайте новую ключевую пару. Подписи V4 проверяйте в версии v1.0.0."),
		),
	)))
}
