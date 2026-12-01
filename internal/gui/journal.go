package gui

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
)

func logResultImportance(result string) widget.Importance {
	switch result {
	case audit.ResultSuccess:
		return widget.SuccessImportance
	case audit.ResultInvalid, audit.ResultError:
		return widget.DangerImportance
	case audit.ResultDenied:
		return widget.WarningImportance
	}
	return widget.MediumImportance
}

func (u *desktopUI) journalPage() fyne.CanvasObject {
	var all, filtered, visible []audit.Entry
	var rows [][]string
	var ready bool
	index, size, selected := 0, 10, -1
	headers := []string{"№", "Дата и время", "Операция", "Результат", "Причина", "мс", "Key ID"}
	status := widget.NewLabel("Журнал ещё не загружен.")
	status.Wrapping = fyne.TextWrapWord
	counts := widget.NewLabel("Всего: —")
	counts.Wrapping = fyne.TextWrapWord
	pageInfo := widget.NewLabel("Страница 1 / 1")
	pageInfo.Alignment = fyne.TextAlignCenter
	rangeInfo := widget.NewLabel("Записей нет")
	selectionInfo := widget.NewLabel("Двойной клик по строке — подробности события.")
	selectionInfo.Wrapping = fyne.TextWrapWord
	operation := widget.NewSelect(logOptions(logOperations), nil)
	operation.SetSelectedIndex(0)
	result := widget.NewSelect(logOptions(logResults), nil)
	result.SetSelectedIndex(0)
	period := widget.NewSelect([]string{logAllTime, logToday, logWeek, logMonth}, nil)
	period.SetSelectedIndex(0)
	query := widget.NewEntry()
	query.SetPlaceHolder("Поиск: Key ID, причина, хеш или #номер")
	pageSize := widget.NewSelect([]string{"10", "20", "50", "100"}, nil)
	pageSize.SetSelected("10")
	var clicks logClickTracker
	var table *widget.Table
	table = widget.NewTable(func() (int, int) { return len(rows), len(headers) }, func() fyne.CanvasObject {
		return newLogTableCell()
	}, func(id widget.TableCellID, obj fyne.CanvasObject) {
		cell := obj.(*logTableCell)
		cell.action = nil
		l := cell.label
		l.Importance = widget.MediumImportance
		l.TextStyle = fyne.TextStyle{}
		l.Alignment = fyne.TextAlignLeading
		if id.Row < 0 || id.Row >= len(rows) || id.Col < 0 || id.Col >= len(headers) {
			l.SetText("")
			return
		}
		if id.Col == 0 || id.Col == 5 {
			l.Alignment = fyne.TextAlignTrailing
		}
		if id.Col == 3 {
			e := visible[id.Row]
			l.Importance = logResultImportance(e.Result)
			l.TextStyle = fyne.TextStyle{Bold: true}
		}
		l.SetText(rows[id.Row][id.Col])
		sequence := visible[id.Row].Sequence
		cell.action = func() {
			if u.busy || !ready || id.Row >= len(visible) || visible[id.Row].Sequence != sequence {
				clicks.reset()
				return
			}
			entry := visible[id.Row]
			open := clicks.tap(sequence, time.Now(), fyne.CurrentApp().Driver().DoubleTapDelay())
			table.Select(id)
			u.window.Canvas().Focus(table)
			if open {
				u.showLogEntry(entry)
			}
		}
	})
	table.ShowHeaderRow = true
	table.CreateHeader = func() fyne.CanvasObject {
		l := widget.NewLabelWithStyle(" ", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
		l.SizeName = theme.SizeNameCaptionText
		l.Truncation = fyne.TextTruncateEllipsis
		return l
	}
	table.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		l := obj.(*widget.Label)
		if id.Col >= 0 && id.Col < len(headers) {
			l.SetText(headers[id.Col])
		} else {
			l.SetText("")
		}
	}
	details := widget.NewButton("Подробности", func() {
		clicks.reset()
		if selected >= 0 && selected < len(visible) {
			u.showLogEntry(visible[selected])
		}
	})
	details.Disable()
	var render func()
	first := widget.NewButton("В начало", func() { index = 0; render() })
	prev := widget.NewButton("‹ Назад", func() { index--; render() })
	next := widget.NewButton("Вперёд ›", func() { index++; render() })
	last := widget.NewButton("В конец", func() { index = len(filtered) / size; render() })
	toggle := func(b *widget.Button, enabled bool) {
		if enabled {
			b.Enable()
		} else {
			b.Disable()
		}
	}
	clearSelection := func() {
		selected = -1
		details.Disable()
		selectionInfo.SetText("Двойной клик по строке — подробности события.")
	}
	render = func() {
		clicks.reset()
		table.UnselectAll()
		clearSelection()
		start, end, p, pages := logPageBounds(len(filtered), size, index)
		index = p
		visible = filtered[start:end]
		rows = make([][]string, 0, end-start)
		for _, e := range visible {
			rows = append(rows, logCells(e))
		}
		table.Refresh()
		table.ScrollToTop()
		pageInfo.SetText(fmt.Sprintf("Страница %d / %d", index+1, pages))
		if !ready {
			rangeInfo.SetText("Нет проверенных данных")
		} else if len(filtered) == 0 {
			rangeInfo.SetText("Нет записей по заданным условиям")
		} else {
			rangeInfo.SetText(fmt.Sprintf("Записи %d–%d из %d", start+1, end, len(filtered)))
		}
		toggle(first, ready && index > 0)
		toggle(prev, ready && index > 0)
		toggle(next, ready && index+1 < pages)
		toggle(last, ready && index+1 < pages)
	}
	table.OnSelected = func(id widget.TableCellID) {
		if id.Row >= 0 && id.Row < len(rows) {
			selected = id.Row
			selectionInfo.SetText(fmt.Sprintf("Событие № %d · двойной клик — подробности", visible[selected].Sequence))
			details.Enable()
		}
	}
	table.OnUnselected = func(widget.TableCellID) { clearSelection() }
	apply := func() {
		index = 0
		if ready {
			filtered = filterLog(all, logFilter{operation: logCode(logOperations, operation.Selected), result: logCode(logResults, result.Selected), query: query.Text, since: logSince(period.Selected, time.Now())})
			success, invalid, denied, failed := 0, 0, 0, 0
			for _, e := range filtered {
				switch e.Result {
				case audit.ResultSuccess:
					success++
				case audit.ResultInvalid:
					invalid++
				case audit.ResultDenied:
					denied++
				case audit.ResultError:
					failed++
				}
			}
			counts.SetText(fmt.Sprintf("Всего: %d   ·   Найдено: %d   ·   Успех: %d   ·   Недейств.: %d   ·   Отказ: %d   ·   Ошибка: %d", len(all), len(filtered), success, invalid, denied, failed))
		} else {
			filtered = nil
			counts.SetText("Всего: —")
		}
		render()
	}
	operation.OnChanged = func(string) { apply() }
	result.OnChanged = func(string) { apply() }
	period.OnChanged = func(string) { apply() }
	query.OnChanged = func(string) { apply() }
	pageSize.OnChanged = func(s string) {
		n, err := strconv.Atoi(s)
		if err == nil && n > 0 {
			size = n
			index = 0
			render()
		}
	}
	reset := widget.NewButton("Сбросить", func() {
		operation.SetSelectedIndex(0)
		result.SetSelectedIndex(0)
		period.SetSelectedIndex(0)
		query.SetText("")
		apply()
	})
	refresh := func() {
		if u.busy {
			return
		}
		// Hide old results during validation; a damaged log must not look verified.
		ready = false
		all = nil
		status.Importance = widget.MediumImportance
		apply()
		u.run("Проверка журнала", status, func() (out outcome) {
			// The existing cooperative lock protects the snapshot against our other writers.
			j, err := audit.Open(u.journalPath)
			if err != nil {
				return outcome{err: err}
			}
			defer func() { out.err = errors.Join(out.err, j.Close()) }()
			entries, err := audit.ReadAll(u.journalPath)
			if err != nil {
				return outcome{err: err}
			}
			return outcome{text: "Хеш-цепочка согласована.", auditEntries: entries}
		}, func(o outcome) {
			if o.err != nil {
				status.Importance = widget.DangerImportance
				status.SetText("Журнал недоступен: " + o.err.Error())
				ready = false
				all = nil
				apply()
				return
			}
			all = o.auditEntries
			ready = true
			status.Importance = widget.SuccessImportance
			message := "Хеш-цепочка согласована"
			if len(all) == 0 {
				message = "Журнал пуст"
				status.Importance = widget.MediumImportance
			}
			status.SetText(message + " · Обновлено в " + time.Now().Format("15:04:05"))
			apply()
		})
	}
	refreshButton := u.action("Обновить", theme.ViewRefreshIcon(), refresh)
	u.refreshJournal = refresh
	top := container.NewVBox(textLine("Журнал событий", fg, 25, true), note("Аудит операций · новые записи сверху · время местное"),
		container.NewBorder(nil, nil, nil, refreshButton, status),
		container.NewGridWithColumns(3, field("Операция", operation), field("Результат", result), field("Период", period)),
		container.NewBorder(nil, nil, nil, reset, query), counts)
	pager := container.NewCenter(container.NewHBox(first, prev, pageInfo, next, last))
	bottom := container.NewVBox(container.NewBorder(nil, nil, rangeInfo, container.NewHBox(widget.NewLabel("На странице:"), pageSize), nil), pager, container.NewBorder(nil, nil, nil, details, selectionInfo), note("Хеш-цепочка выявляет несогласованные изменения, но не полный пересчёт или удаление корректного окончания."))
	apply()
	return container.NewPadded(container.NewBorder(top, bottom, nil, nil, container.New(logTableLayout{}, table)))
}

func (u *desktopUI) showLogEntry(e audit.Entry) {
	key := e.KeyID
	if key == "" {
		key = "Не зарегистрирован"
	}
	reason := logLabel(logReasons, e.Reason)
	if e.Reason == "" {
		reason = "—"
	}
	keyContext := ""
	if e.KeyID != "" {
		switch e.Operation {
		case audit.OpVerify:
			keyContext = " (выбранный ключ проверки; принадлежность сотруднику не подтверждается)"
		case audit.OpVerifyTrusted:
			if e.Result == audit.ResultSuccess {
				keyContext = " (подпись проверена доверенным ключом)"
			} else {
				keyContext = " (заявленный в подписи ID; подписант не подтверждён)"
			}
		case audit.OpSign:
			keyContext = " (из расшифрованного закрытого ключа)"
		case audit.OpTrustImport, audit.OpTrustRemove:
			keyContext = " (идентификатор операции с хранилищем)"
		}
	}
	body := note(fmt.Sprintf("Событие № %d\nДата и время (UTC): %s\nМестное время: %s\nОперация: %s (%s)\nРезультат: %s (%s)\nПричина: %s\nДлительность: %d мс\n\nKey ID: %s\n\nХеш предыдущей записи: %s\n\nХеш записи: %s", e.Sequence, e.Timestamp, logLocalTime(e.Timestamp), logLabel(logOperations, e.Operation), e.Operation, logLabel(logResults, e.Result), e.Result, reason, e.DurationMS, key+keyContext, e.PrevHash, e.Hash))
	body.Wrapping = fyne.TextWrapBreak
	body.Selectable = true
	copyJSON := widget.NewButton("Копировать JSON", func() {
		data, err := json.MarshalIndent(e, "", "  ")
		if err == nil {
			fyne.CurrentApp().Clipboard().SetContent(string(data))
		}
	})
	copyKey := widget.NewButton("Копировать Key ID", func() { fyne.CurrentApp().Clipboard().SetContent(e.KeyID) })
	if e.KeyID == "" {
		copyKey.Disable()
	}
	content := container.NewBorder(nil, container.NewHBox(copyJSON, copyKey), nil, nil, container.NewVScroll(body))
	d := dialog.NewCustom("Подробности события", "Закрыть", content, u.window)
	d.Resize(fyne.NewSize(680, 470))
	d.Show()
}
