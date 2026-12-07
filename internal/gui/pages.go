package gui

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	spxcontainer "github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/documents"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/service"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

func resultLabel() *widget.Label {
	l := widget.NewLabel("Здесь появится результат операции.")
	l.Selectable = true
	l.Wrapping = fyne.TextWrapBreak
	return l
}
func resultCard(r *widget.Label, actions ...fyne.CanvasObject) fyne.CanvasObject {
	items := []fyne.CanvasObject{textLine("Результат", fg, 17, true), r}
	return card(append(items, actions...)...)
}
func formActions(buttons ...fyne.CanvasObject) fyne.CanvasObject {
	return container.NewHBox(buttons...)
}
func passwordEntry() *widget.Entry {
	p := widget.NewPasswordEntry()
	p.SetPlaceHolder("Введите пароль")
	return p
}
func validName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\\:") && filepath.Base(n) == n
}

// keyIDCopyButton copies only a verified, complete public key identifier.
// This button is not in u.actions: its availability follows the displayed ID.
func keyIDCopyButton() (*widget.Button, func(string)) {
	var value string
	var b *widget.Button
	b = widget.NewButton("Копировать Key ID", func() {
		if value == "" {
			return
		}
		fyne.CurrentApp().Clipboard().SetContent(value)
		b.SetText("Key ID скопирован")
	})
	b.Disable()
	setID := func(id string) {
		value = id
		b.SetText("Копировать Key ID")
		if id == "" {
			b.Disable()
		} else {
			b.Enable()
		}
	}
	return b, setID
}

func (u *desktopUI) keysPage() fyne.CanvasObject {
	folder, folderView := u.folderField("Каталог для ключевой пары")
	name := widget.NewEntry()
	name.SetPlaceHolder("Например: user3")
	password, confirm := passwordEntry(), passwordEntry()
	autoTrust := widget.NewCheck("Добавить открытый ключ в доверенное хранилище", nil)
	autoTrust.SetChecked(true)
	copyID, setID := keyIDCopyButton()
	r := resultLabel()
	b := u.action("Создать ключевую пару", theme.AccountIcon(), func() {
		d, n, p, c := folder.Text, strings.TrimSpace(name.Text), password.Text, confirm.Text
		addToTrust := autoTrust.Checked
		setID("")
		password.SetText("")
		confirm.SetText("")
		if d == "" || !validName(n) {
			r.SetText("Укажите каталог и допустимое имя ключевой пары.")
			return
		}
		if p != c {
			r.SetText("Пароли не совпадают.")
			return
		}
		if len(p) < keystore.MinPasswordSize || len(p) > keystore.MaxPasswordSize {
			r.SetText("Длина пароля должна составлять от 12 до 1024 байт.")
			return
		}
		base := filepath.Join(d, n)
		u.run("Генерация ключей", r, func() outcome {
			return u.withService(func(s *service.AuditedService) outcome {
				id, err := s.GenerateKeys(base, p)
				if err != nil {
					return outcome{err: err}
				}
				created := fmt.Sprintf("Ключевая пара создана.\nKey ID: %x\nОткрытый ключ: %s.spxpub\nЗакрытый ключ: %s.spxkey", id, base, base)
				result := outcome{text: created, keyID: hex.EncodeToString(id[:])}
				if !addToTrust {
					result.text += "\nАвтоматическое добавление отключено."
					return result
				}
				store, err := truststore.New(u.trustPath)
				if err == nil {
					// The expected ID comes from key generation, not from
					// the file supplied to the import function.
					err = s.ImportTrustedKey(base+".spxpub", id, store)
				}
				if err != nil {
					result.text += "\nКлючевые файлы сохранены. Автоматический импорт не подтверждён; проверьте хранилище."
					result.err = fmt.Errorf("добавление доверенного ключа: %w", err)
					return result
				}
				result.text += "\nОткрытый ключ добавлен в доверенное хранилище."
				return result
			})
		}, func(o outcome) {
			setID(o.keyID)
		})
	})
	return page("Генерация ключей", "Создайте открытый ключ для проверки и закрытый ключ для подписания.",
		card(field("Каталог сохранения", folderView), field("Имя ключевой пары", name),
			container.NewGridWithColumns(2, field("Пароль закрытого ключа", password), field("Подтверждение пароля", confirm)),
			note("Используйте уникальный пароль длиной от 12 до 1024 байт."),
			autoTrust, formActions(b)),
		resultCard(r, formActions(copyID)))
}
func (u *desktopUI) signPage() fyne.CanvasObject {
	doc, docView := u.fileField("Выберите документ")
	key, keyView := u.fileField("Файл .spxkey")
	output := widget.NewEntry()
	output.SetPlaceHolder("По умолчанию: путь документа + .spxsig")
	password := passwordEntry()
	r := resultLabel()
	b := u.action("Подписать документ", theme.DocumentCreateIcon(), func() {
		d, k, o, p := doc.Text, key.Text, output.Text, password.Text
		password.SetText("")
		if d == "" || k == "" {
			r.SetText("Укажите документ и закрытый ключ.")
			return
		}
		if o == "" {
			o = d + ".spxsig"
		}
		u.run("Подписание документа", r, func() outcome {
			return u.withService(func(s *service.AuditedService) outcome {
				err := s.SignFile(d, k, o, p)
				if err != nil {
					return outcome{err: err}
				}
				return outcome{text: "Документ подписан.\nФайл подписи: " + o}
			})
		}, nil)
	})
	return page("Подписание документа", "Создайте отдельный файл электронной подписи для выбранного документа.",
		card(field("Документ", docView), field("Закрытый ключ", keyView),
			field("Пароль закрытого ключа", password), field("Путь файла подписи (необязательно)", output),
			formActions(b)),
		resultCard(r))
}
func (u *desktopUI) verifyPage() fyne.CanvasObject {
	doc, docView := u.fileField("Выберите документ")
	sig, sigView := u.fileField("Файл .spxsig (необязательно)")
	key, keyView := u.fileField("Файл .spxpub")
	trusted := widget.NewCheck("Использовать доверенное хранилище", nil)
	trusted.SetChecked(true)
	manualField := field("Открытый ключ для ручной проверки", keyView)
	manualField.Hide()
	trusted.OnChanged = func(v bool) {
		if v {
			manualField.Hide()
		} else {
			manualField.Show()
		}
	}
	r := resultLabel()
	b := u.action("Проверить подпись", theme.ConfirmIcon(), func() {
		d, g, k, useStore := doc.Text, sig.Text, key.Text, trusted.Checked
		if d == "" || (!useStore && k == "") {
			r.SetText("Укажите необходимые файлы.")
			return
		}
		if g == "" {
			g = d + ".spxsig"
		}
		u.run("Проверка подписи", r, func() outcome {
			return u.withService(func(s *service.AuditedService) outcome {
				var valid bool
				var err error
				if useStore {
					var store *truststore.Store
					store, err = truststore.New(u.trustPath)
					if err == nil {
						valid, err = s.VerifyTrustedFile(d, g, store)
					}
				} else {
					valid, err = s.VerifyFile(d, k, g)
				}
				if errors.Is(err, truststore.ErrUntrustedKey) {
					return outcome{text: "НЕИЗВЕСТНЫЙ КЛЮЧ. Криптографическая проверка не выполнена.", warning: true}
				}
				if err != nil {
					return outcome{err: err}
				}
				if !valid {
					return outcome{text: "ПОДПИСЬ НЕДЕЙСТВИТЕЛЬНА", warning: true}
				}
				if useStore {
					return outcome{text: "ПОДПИСЬ ДЕЙСТВИТЕЛЬНА. Ключ присутствует в локальном доверенном хранилище."}
				}
				return outcome{text: "ПОДПИСЬ ДЕЙСТВИТЕЛЬНА относительно выбранного ключа. Принадлежность ключа подписанту не установлена приложением."}
			})
		}, nil)
	})
	return page("Проверка подписи", "Убедитесь, что документ соответствует подписи и открытому ключу.",
		card(field("Документ", docView), field("Подпись (по умолчанию рядом с документом)", sigView),
			trusted, manualField, formActions(b)),
		resultCard(r))
}
func (u *desktopUI) trustedPage() fyne.CanvasObject {
	key, keyView := u.fileField("Выберите .spxpub")
	expected := widget.NewEntry()
	expected.SetPlaceHolder("64 шестнадцатеричных символа")
	remove := widget.NewEntry()
	remove.SetPlaceHolder("Key ID ключа для исключения")
	r := resultLabel()
	actual := note("Выберите файл и нажмите «Показать Key ID».")
	copyID, setID := keyIDCopyButton()
	list := resultLabel()
	list.SetText("Список ещё не загружен.")
	key.OnChanged = func(string) {
		setID("")
		actual.SetText("Файл изменён. Проверьте его Key ID.")
	}
	preview := u.action("Показать Key ID", theme.InfoIcon(), func() {
		setID("")
		k := strings.TrimSpace(key.Text)
		if k == "" {
			actual.SetText("Выберите открытый ключ .spxpub.")
			return
		}
		u.run("Чтение идентификатора", actual, func() outcome {
			data, err := documents.ReadLimited(k, spxcontainer.PublicKeyContainerSize)
			if err != nil {
				return outcome{err: err}
			}
			publicKey, err := spxcontainer.DecodePublicKey(data)
			if err != nil {
				return outcome{err: err}
			}
			id, err := spxcontainer.KeyIDFor(publicKey)
			if err != nil {
				return outcome{err: err}
			}
			return outcome{text: hex.EncodeToString(id[:])}
		}, func(o outcome) {
			if strings.TrimSpace(key.Text) != k {
				actual.SetText("Файл изменён. Проверьте его Key ID.")
				return
			}
			if o.err == nil {
				actual.SetText("Key ID файла: " + o.text)
				setID(o.text)
			}
		})
	})
	refreshList := func() {
		u.run("Чтение хранилища", list, func() outcome {
			store, err := truststore.New(u.trustPath)
			if err != nil {
				return outcome{err: err}
			}
			files, err := os.ReadDir(u.trustPath)
			if err != nil {
				return outcome{err: err}
			}
			lines := []string{}
			bad := 0
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".spxpub") {
					continue
				}
				id, err := truststore.ParseKeyID(strings.TrimSuffix(f.Name(), ".spxpub"))
				if err != nil {
					bad++
					continue
				}
				if _, err := store.Lookup(id); err != nil {
					bad++
					continue
				}
				lines = append(lines, hex.EncodeToString(id[:]))
			}
			return outcome{text: fmt.Sprintf("Корректных ключей: %d. Повреждённых записей: %d.", len(lines), bad), warning: bad > 0, entries: lines}
		}, func(o outcome) {
			if o.err != nil {
				return
			}
			if len(o.entries) == 0 {
				list.SetText(o.text + "\nНет корректных доверенных ключей.")
			} else {
				list.SetText(o.text + "\n\n" + strings.Join(o.entries, "\n"))
			}
		})
	}
	imp := u.action("Импортировать ключ", theme.FolderOpenIcon(), func() {
		k, v := strings.TrimSpace(key.Text), strings.TrimSpace(expected.Text)
		if k == "" {
			r.SetText("Выберите открытый ключ .spxpub.")
			return
		}
		id, err := truststore.ParseKeyID(v)
		if err != nil {
			r.SetText("Введите ожидаемый Key ID: 64 шестнадцатеричных символа без пробелов. Получите его по доверенному каналу.")
			return
		}
		u.run("Импорт ключа", r, func() outcome {
			return u.withService(func(s *service.AuditedService) outcome {
				store, err := truststore.New(u.trustPath)
				if err == nil {
					err = s.ImportTrustedKey(k, id, store)
				}
				return outcome{text: "Ключ добавлен в доверенное хранилище.", err: err}
			})
		}, func(o outcome) {
			switch {
			case o.err == nil:
				expected.SetText("")
				refreshList()
			case errors.Is(o.err, truststore.ErrKeyIDMismatch):
				r.SetText("Импорт отклонён: Key ID файла не совпадает с ожидаемым идентификатором.")
			case errors.Is(o.err, os.ErrExist):
				r.SetText("Файл с таким Key ID уже существует. Проверьте список доверенных ключей.")
				refreshList()
			}
		})
	})
	del := u.action("Исключить ключ", theme.DeleteIcon(), func() {
		id, err := truststore.ParseKeyID(strings.TrimSpace(remove.Text))
		if err != nil {
			r.SetText("Некорректный Key ID.")
			return
		}
		dialog.ShowConfirm("Исключение ключа", "Исключить этот ключ из локального доверенного хранилища?", func(ok bool) {
			if !ok {
				return
			}
			u.run("Исключение ключа", r, func() outcome {
				return u.withService(func(s *service.AuditedService) outcome {
					store, err := truststore.New(u.trustPath)
					if err == nil {
						err = s.RemoveTrustedKey(id, store)
					}
					return outcome{text: "Ключ исключён из списка доверенных.", err: err}
				})
			}, func(o outcome) {
				if o.err == nil {
					remove.SetText("")
					refreshList()
				}
			})
		}, u.window)
	})
	refresh := u.action("Обновить список", theme.ViewRefreshIcon(), refreshList)
	u.refreshTrusted = refreshList
	return page("Доверенные ключи", "Локальный список собственных ключей и ключей, проверенных по независимому доверенному каналу.",
		card(textLine("Импорт открытого ключа", fg, 17, true), field("Файл открытого ключа", keyView),
			formActions(preview, copyID), actual,
			field("Ожидаемый Key ID", expected), note("Введите идентификатор, полученный от владельца по независимому доверенному каналу."), formActions(imp)),
		resultCard(r), card(textLine("Список ключей", fg, 17, true), list, formActions(refresh)),
		card(textLine("Исключение из списка доверенных", fg, 17, true), remove, formActions(del)))
}
func (u *desktopUI) researchPage() fyne.CanvasObject {
	rows := [][]string{{"V0", "SHAKE256", "103,12"}, {"V1", "Стрибог-256", "943,78"}, {"V2", "Стрибог-512", "2034,79"}, {"V3", "WOTS+", "663,21"}, {"V4", "WOTS+ и FORS", "487,41"}, {"V5", "Оптимизация XMSS", "483,99"}}
	items := []fyne.CanvasObject{textLine("Сравнение V0–V5", fg, 17, true), note("Эксперимент № 1: среднее время подписания, мс; 6 серий по 10 операций, GOMAXPROCS=8.")}
	for _, row := range rows {
		items = append(items, container.NewGridWithColumns(3, textLine(row[0], accent, 14, true), widget.NewLabel(row[1]), widget.NewLabel(row[2])))
	}
	profiles := [][]string{{"V4", "k=35, a=9", "528,57"}, {"V6", "k=40, a=9", "519,31"}, {"V7", "k=48, a=9", "604,47"}, {"V8", "k=35, a=10", "589,85"}}
	profileItems := []fyne.CanvasObject{textLine("Подбор параметров FORS", fg, 17, true), note("Эксперимент № 9: среднее время подписания, мс; 4 серии по 10 операций, GOMAXPROCS=8.")}
	for _, row := range profiles {
		profileItems = append(profileItems, container.NewGridWithColumns(3, textLine(row[0], accent, 14, true), widget.NewLabel(row[1]), widget.NewLabel(row[2])))
	}
	return page("Исследование эффективности", "Исторические результаты измерений криптографического ядра.", card(items...), card(profileItems...), card(textLine("Основная конфигурация", fg, 17, true), note("V6 · 8 исполнителей · k=40, a=9. Размер подписи 172 544 байта.")), note("Сравнивайте версии внутри одной серии экспериментов. Измерения выполнены отдельно, не в GUI. Работоспособность и время выполнения не доказывают криптографическую стойкость."))
}
