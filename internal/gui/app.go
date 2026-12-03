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
	AppName = "SPX — Стрибог · V6"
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
	w.Resize(fyne.NewSize(1160, 780))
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
func card(objects ...fyne.CanvasObject) fyne.CanvasObject {
	r := canvas.NewRectangle(panel)
	r.CornerRadius = 12
	r.StrokeColor = border
	r.StrokeWidth = 1
	return container.NewStack(r, container.NewPadded(container.NewVBox(objects...)))
}
func page(title, subtitle string, items ...fyne.CanvasObject) fyne.CanvasObject {
	all := []fyne.CanvasObject{textLine(title, fg, 25, true), note(subtitle)}
	all = append(all, items...)
	return container.NewVScroll(container.NewPadded(container.NewVBox(all...)))
}
func (u *desktopUI) shell() fyne.CanvasObject {
	u.body = container.NewStack()
	names := []string{"Главная", "Генерация ключей", "Подписание", "Проверка", "Доверенные ключи", "Журнал событий", "Исследование"}
	icons := []fyne.Resource{theme.HomeIcon(), theme.AccountIcon(), theme.DocumentCreateIcon(), theme.ConfirmIcon(), theme.FolderIcon(), theme.ListIcon(), theme.InfoIcon()}
	navItems := []fyne.CanvasObject{textLine("SPX", accent, 32, true), textLine("КРИПТОМОДУЛЬ", muted, 12, true), widget.NewSeparator()}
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
	sideBG.SetMinSize(fyne.NewSize(225, 0))
	sideBottom := container.NewVBox(widget.NewSeparator(), textLine("ООО «ЦДТ»", muted, 13, true), textLine("Исследовательский прототип", muted, 12, false))
	side := container.NewStack(sideBG, container.NewPadded(container.NewBorder(container.NewVBox(navItems...), sideBottom, nil, nil)))
	u.status = widget.NewLabel("Готов к работе")
	u.progress = widget.NewProgressBarInfinite()
	u.progress.Hide()
	footer := container.NewStack(canvas.NewRectangle(sidebar), container.NewPadded(container.NewBorder(nil, nil, u.status, textLine("SPX  /  Prototype", muted, 12, false), u.progress)))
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
	u.status.SetText(label + "…")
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
				message := "Ошибка: " + r.err.Error()
				if r.text != "" && r.keyID != "" {
					message = r.text + "\n" + message
				}
				result.SetText(message)
				u.status.SetText("Ошибка операции")
			case r.warning:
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
		u.actions = append(u.actions, b)
		return card(b, note(description))
	}
	metric := func(name, value string) fyne.CanvasObject {
		return container.NewVBox(textLine(name, muted, 13, false), textLine(value, fg, 23, true))
	}
	hero := card(textLine("SPHINCS+ Стрибог-512", accent, 22, true), note("Параллельная реализация V6 · WOTS+ и FORS (k=40, a=9)"), container.NewGridWithColumns(3, metric("Параметр n", "512 бит"), metric("Исполнители", "8"), metric("Подпись", "172 544 Б")))
	return page("Постквантовая электронная подпись", "Программный модуль электронного документооборота ООО «ЦДТ»", hero, textLine("Основные операции", fg, 18, true), container.NewGridWithColumns(2, quick("Создать ключи", "Генерация и парольная защита", theme.AccountIcon(), 1), quick("Подписать файл", "Создание отсоединённой подписи", theme.DocumentCreateIcon(), 2), quick("Проверить подпись", "Контроль целостности документа", theme.ConfirmIcon(), 3), quick("Журнал событий", "Просмотр результатов операций", theme.ListIcon(), 5)), card(textLine("Криптографические примитивы", fg, 17, true), note("Стрибог-256 / Стрибог-512 · HMAC · PBKDF2 · Кузнечик-MGM")), note("V6: создайте новые ключи. Для ранее подписанных документов V4 используйте релиз v1.0.0. Данные двух версий разделены."), note("Экспериментальный прототип. Не является сертифицированным СКЗИ."), layout.NewSpacer())
}
