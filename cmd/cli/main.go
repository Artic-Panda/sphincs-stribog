package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"golang.org/x/term"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/appdata"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/cryptoengine"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/keystore"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/service"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// printUsage выводит справку.
func printUsage() {
	fmt.Println(`SPHINCS+ Стрибог-512 · V6 (k=40, a=9)
Экспериментальный модуль электронной подписи
Контейнеры V4 несовместимы: используйте новые ключи V6.

Команды:
  keygen  Генерация ключевой пары
  sign    Подписание документа
  verify  Проверка электронной подписи

Справка по команде:
  spx keygen -help
  spx sign -help
  spx verify -help`)
}

// readPassword выполняет скрытый ввод пароля.
func readPassword(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())

	if !term.IsTerminal(fd) {
		return nil, errors.New(
			"требуется интерактивный терминал",
		)
	}

	fmt.Fprint(os.Stderr, prompt)

	password, err := term.ReadPassword(fd)

	fmt.Fprintln(os.Stderr)

	if err != nil {
		clear(password)
		return nil, err
	}

	return password, nil
}

// fail выводит сообщение об ошибке.
func fail(err error) int {
	fmt.Fprintln(os.Stderr, "Ошибка:", err)
	return 2
}

func run(args []string) int {

	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {

	case "keygen":
		return runKeygen(args[1:])

	case "sign":
		return runSign(args[1:])

	case "verify":
		return runVerify(args[1:])

	case "help", "-help", "--help", "-h":
		printUsage()
		return 0

	default:
		printUsage()
		return fail(errors.New("неизвестная команда"))
	}
}

// newService создаёт сервис с выбранной
// степенью параллелизма.

func newService(
	workers int,
) (*service.AuditedService, error) {

	paths, err := appdata.Resolve()
	if err != nil {
		return nil, err
	}
	svc, err := service.OpenAudited(workers, paths.Journal)

	if err != nil {
		return nil, err
	}

	runtime.GOMAXPROCS(workers)

	return svc, nil
}

// runKeygen выполняет генерацию ключевой пары.
func runKeygen(args []string) (code int) {

	fs := flag.NewFlagSet(
		"keygen",
		flag.ContinueOnError,
	)

	output := fs.String(
		"out", "",
		"Путь для сохранения ключей без расширения",
	)

	workers := fs.Int(
		"workers",
		cryptoengine.DefaultWorkers,
		"Количество рабочих goroutine",
	)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *output == "" || fs.NArg() != 0 {
		return fail(errors.New(
			"укажите путь через параметр -out",
		))
	}

	svc, err := newService(*workers)
	if err != nil {
		return fail(err)
	}

	defer func() {
		if err := svc.Close(); err != nil {
			code = fail(err)
		}
	}()

	password, err := readPassword("Введите новый пароль: ")
	if err != nil {
		return fail(err)
	}
	defer clear(password)

	if len(password) < keystore.MinPasswordSize ||
		len(password) > keystore.MaxPasswordSize {

		return fail(fmt.Errorf(
			"длина пароля должна составлять от %d до %d байт",
			keystore.MinPasswordSize,
			keystore.MaxPasswordSize,
		))
	}

	confirmation, err := readPassword("Повторите пароль: ")
	if err != nil {
		return fail(err)
	}
	defer clear(confirmation)

	if !bytes.Equal(password, confirmation) {
		return fail(errors.New("пароли не совпадают"))
	}

	fmt.Println("Генерация ключевой пары...")

	start := time.Now()

	id, err := svc.GenerateKeys(
		*output,
		string(password),
	)

	if err != nil {
		return fail(err)
	}

	elapsed := time.Since(start)

	fmt.Println("Ключевая пара успешно создана.")
	fmt.Println("Открытый ключ:", *output+".spxpub")
	fmt.Println("Закрытый ключ:", *output+".spxkey")
	fmt.Printf("Key ID: %x\n", id[:])
	fmt.Println("Время операции:", elapsed)

	return 0
}

// runSign выполняет подписание документа.
func runSign(args []string) (code int) {

	fs := flag.NewFlagSet(
		"sign",
		flag.ContinueOnError,
	)

	document := fs.String(
		"file", "", "Путь к документу",
	)

	privateKey := fs.String(
		"key", "", "Путь к закрытому ключу",
	)

	output := fs.String(
		"out", "", "Путь для сохранения подписи",
	)

	workers := fs.Int(
		"workers",
		cryptoengine.DefaultWorkers,
		"Количество рабочих goroutine",
	)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *document == "" || *privateKey == "" ||
		fs.NArg() != 0 {

		return fail(errors.New(
			"укажите параметры -file и -key",
		))
	}

	if *output == "" {
		*output = *document + ".spxsig"
	}

	svc, err := newService(*workers)
	if err != nil {
		return fail(err)
	}

	defer func() {
		if err := svc.Close(); err != nil {
			code = fail(err)
		}
	}()

	password, err := readPassword("Введите пароль ключа: ")
	if err != nil {
		return fail(err)
	}
	defer clear(password)

	fmt.Println("Формирование электронной подписи...")

	start := time.Now()

	err = svc.SignFile(
		*document,
		*privateKey,
		*output,
		string(password),
	)

	if err != nil {

		if errors.Is(err, keystore.ErrAuthentication) {
			return fail(errors.New(
				"неверный пароль или повреждённый ключ",
			))
		}

		return fail(err)
	}

	elapsed := time.Since(start)

	fmt.Println("Документ успешно подписан.")
	fmt.Println("Документ:", *document)
	fmt.Println("Файл подписи:", *output)
	fmt.Println("Рабочих goroutine:", *workers)
	fmt.Println("Время операции:", elapsed)

	return 0
}

// runVerify выполняет проверку подписи.
func runVerify(args []string) (code int) {

	fs := flag.NewFlagSet(
		"verify",
		flag.ContinueOnError,
	)

	document := fs.String(
		"file", "", "Путь к документу",
	)

	publicKey := fs.String(
		"key", "", "Путь к доверенному открытому ключу",
	)

	signature := fs.String(
		"sig", "", "Путь к электронной подписи",
	)

	workers := fs.Int(
		"workers",
		cryptoengine.DefaultWorkers,
		"Количество рабочих goroutine",
	)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *document == "" || *publicKey == "" ||
		fs.NArg() != 0 {

		return fail(errors.New(
			"укажите параметры -file и -key",
		))
	}

	if *signature == "" {
		*signature = *document + ".spxsig"
	}

	svc, err := newService(*workers)
	if err != nil {
		return fail(err)
	}

	defer func() {
		if err := svc.Close(); err != nil {
			code = fail(err)
		}
	}()

	fmt.Println("Проверка электронной подписи...")

	start := time.Now()

	valid, err := svc.VerifyFile(
		*document,
		*publicKey,
		*signature,
	)

	if err != nil {
		return fail(err)
	}

	elapsed := time.Since(start)

	if valid {
		fmt.Println("Результат: ПОДПИСЬ ДЕЙСТВИТЕЛЬНА")
		fmt.Println("Документ:", *document)
		fmt.Println("Открытый ключ:", *publicKey)
		fmt.Println("Время проверки:", elapsed)

		return 0
	}

	fmt.Println("Результат: ПОДПИСЬ НЕДЕЙСТВИТЕЛЬНА")
	fmt.Println("Документ, подпись или ключ не соответствуют друг другу.")
	fmt.Println("Время проверки:", elapsed)

	return 1
}
