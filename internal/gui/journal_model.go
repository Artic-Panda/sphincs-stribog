package gui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
)

type logChoice struct{ label, code string }

var logOperations = []logChoice{
	{"Все операции", ""}, {"Генерация ключей", audit.OpKeygen}, {"Подписание", audit.OpSign}, {"Ручная проверка", audit.OpVerify}, {"Доверенная проверка", audit.OpVerifyTrusted}, {"Импорт ключа", audit.OpTrustImport}, {"Исключение ключа", audit.OpTrustRemove},
}
var logResults = []logChoice{
	{"Все результаты", ""}, {"Успешно", audit.ResultSuccess}, {"Недействительна", audit.ResultInvalid}, {"Отказ", audit.ResultDenied}, {"Ошибка", audit.ResultError},
}
var logReasons = []logChoice{
	{"Без причины", audit.ReasonNone}, {"Пароль / ключ", audit.ReasonAuthentication}, {"Недоверенный ключ", audit.ReasonUntrustedKey}, {"Неверная подпись", audit.ReasonInvalidSig}, {"Key ID не совпадает", audit.ReasonKeyIDMismatch}, {"Ошибка ввода-вывода", audit.ReasonIO}, {"Некорректный ввод", audit.ReasonInvalidInput}, {"Прочее", audit.ReasonOther},
}

func logLabel(choices []logChoice, code string) string {
	for _, c := range choices {
		if c.code == code {
			return c.label
		}
	}
	return code
}
func logCode(choices []logChoice, label string) string {
	for _, c := range choices {
		if c.label == label {
			return c.code
		}
	}
	return ""
}
func logOptions(choices []logChoice) []string {
	r := make([]string, len(choices))
	for i, c := range choices {
		r[i] = c.label
	}
	return r
}

const (
	logAllTime = "За всё время"
	logToday   = "Сегодня"
	logWeek    = "Последние 7 суток"
	logMonth   = "Последние 30 суток"
)

func logSince(period string, now time.Time) time.Time {
	switch period {
	case logToday:
		y, m, d := now.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	case logWeek:
		return now.Add(-7 * 24 * time.Hour)
	case logMonth:
		return now.Add(-30 * 24 * time.Hour)
	}
	return time.Time{}
}
func logLocalTime(timestamp string) string {
	t, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return timestamp
	}
	return t.Local().Format("02.01.06 15:04:05")
}

type logFilter struct {
	operation, result, query string
	since                    time.Time
}

// Input is the validated journal in ascending sequence order. Output is newest first.
func filterLog(entries []audit.Entry, f logFilter) []audit.Entry {
	q := strings.ToLower(strings.TrimSpace(f.query))
	result := make([]audit.Entry, 0)
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if f.operation != "" && e.Operation != f.operation || f.result != "" && e.Result != f.result {
			continue
		}
		if !f.since.IsZero() {
			t, err := time.Parse(time.RFC3339Nano, e.Timestamp)
			if err != nil || t.Before(f.since) {
				continue
			}
		}
		if q != "" {
			haystack := strings.ToLower(strings.Join([]string{e.KeyID, e.Hash, e.PrevHash, e.Operation, e.Result, e.Reason, logLabel(logOperations, e.Operation), logLabel(logResults, e.Result), logLabel(logReasons, e.Reason), e.Timestamp, logLocalTime(e.Timestamp)}, " "))
			// A query starting with # is an exact sequence number.
			if strings.HasPrefix(q, "#") {
				if strings.TrimPrefix(q, "#") != strconv.FormatUint(e.Sequence, 10) {
					continue
				}
			} else if !strings.Contains(haystack, q) && !strings.Contains(strconv.FormatUint(e.Sequence, 10), q) {
				continue
			}
		}
		result = append(result, e)
	}
	return result
}
func logPageBounds(count, size, index int) (start, end, page, pages int) {
	if size < 1 {
		size = 10
	}
	if count < 0 {
		count = 0
	}
	pages = (count + size - 1) / size
	if pages == 0 {
		pages = 1
	}
	if index < 0 {
		index = 0
	}
	if index >= pages {
		index = pages - 1
	}
	start = index * size
	end = min(start+size, count)
	return start, end, index, pages
}
func logCells(e audit.Entry) []string {
	key := e.KeyID
	if len(key) > 12 {
		key = key[:8] + "…" + key[len(key)-4:]
	}
	if key == "" {
		key = "—"
	}
	reason := logLabel(logReasons, e.Reason)
	if e.Reason == "" {
		reason = "—"
	}
	return []string{strconv.FormatUint(e.Sequence, 10), logLocalTime(e.Timestamp), logLabel(logOperations, e.Operation), logLabel(logResults, e.Result), reason, fmt.Sprintf("%d", e.DurationMS), key}
}
