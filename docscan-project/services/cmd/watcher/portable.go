package main

// Опис: docscan-project/DOCSCAN.md#portable — портативний DocScan: скан з флешки, усе зберігається на флешці.

// Портативний режим: тека DocScan\ на флешці (deploy/make-portable.ps1 складає її з пакета DocScan), на ПК нічого
// не встановлюється. Запуск — з PowerShell (для знешкодження в чужих профілях — від імені адміністратора):
//
//	E:\DocScan\docscan.exe -ScanDocs -Detect               документи на всіх локальних дисках, лише виявлення
//	E:\DocScan\docscan.exe -ScanDocs -Disarm               виявлення + знешкодження (оригінал — у карантин на флешці)
//	E:\DocScan\docscan.exe -ScanPath C:\Users\x\Desktop -Detect    тека / файл / не системний диск (кілька — через кому)
//	E:\DocScan\docscan.exe -Decrypt <файл карантину / макросу> -Out <куди>   розшифрувати збережене
//
// Тека:   docscan.exe (= docscan-watcher.exe), bin\ (yara64, yarac64, DLL), rules\ (зашифровані правила)
// Скан:   results\<ПК>_<дата-час>\ — report.json (підсумок і записи HIGH / MEDIUM у форматі записів для Wazuh),
//         report.txt (те саме для людини), scan.log, quarantine\ (оригінали знешкоджених), macros\ (код макросів,
//         звіти про об'єкти); results\scan\cache.json — sha256 файлів, що вже вийшли чистими з цими правилами
//         (наступний скан, і на іншому ПК, їх не перевіряє вдруге).
// Карантин і макроси зашифровані (pkg/dsenc), як у встановленому DocScan, — антивірус флешку не чіпає.
//
// Той самий код скану, що й у служби (scanjob.go: обхід документів, захист системних і програмних тек — там лише
// повідомлення, носій лише для читання — лише повідомлення), але: одна команда — один скан, у Wazuh нічого не
// йде, встановлену службу DocScan не чіпає, вставлені під час скану носії самі не скануються.
//
// Ctrl+C — зупинити скан (звіт про перевірене буде); вдруге — вийти одразу.
// Код виходу: 0 — загроз немає, 3 — знайдено загрози, 4 — скан зупинено (Ctrl+C), 1 — помилка, 2 — параметри.

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"docscan/services/pkg/dsenc"
	"docscan/services/pkg/osname"
)

// portableMode — docscan.exe (портативна тека) або явний -Portable.
func portableMode(args []string) bool {
	if len(args) == 0 {
		return false
	}
	name := args[0]
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.ToLower(strings.TrimSuffix(name, ".exe"))
	if name == "docscan" {
		return true
	}
	for _, a := range args[1:] {
		if strings.EqualFold(strings.TrimLeft(a, "-"), "Portable") {
			return true
		}
	}
	return false
}

func portableArgs(args []string) []string {
	var o []string
	for _, a := range args[1:] {
		if !strings.EqualFold(strings.TrimLeft(a, "-"), "Portable") {
			o = append(o, a)
		}
	}
	return o
}

type portableOpts struct {
	docs           bool
	paths          []string
	detect, disarm bool
	workers        int
	maxSizeMB      int
	root           string
	decrypt, out   string
}

const portableUsage = `DocScan portable - scan the documents of this PC, everything is stored next to docscan.exe

  docscan.exe -ScanDocs -Detect                  documents on all local disks, report only
  docscan.exe -ScanDocs -Disarm                  report + disarm (the original goes to quarantine\ next to docscan.exe)
  docscan.exe -ScanPath <folder|file|D:\>[,...] -Detect | -Disarm
  docscan.exe -Decrypt <stored file> [-Out <file>]   decrypt a quarantine / macro file (stdout without -Out)

  -Workers N     parallel scans (default: automatic)
  -MaxSizeMB N   larger files are skipped (default 100)

Results: results\<PC>_<date-time>\report.txt, report.json, scan.log, quarantine\, macros\
Exit code: 0 no threats, 3 threats found, 4 stopped (Ctrl+C), 1 error, 2 bad parameters`

func parsePortable(args []string, out io.Writer) (*portableOpts, error) {
	fs := flag.NewFlagSet("docscan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o := &portableOpts{}
	paths := &listFlag{}
	fs.BoolVar(&o.docs, "ScanDocs", false, "")
	fs.Var(paths, "ScanPath", "")
	fs.BoolVar(&o.detect, "Detect", false, "")
	fs.BoolVar(&o.disarm, "Disarm", false, "")
	fs.IntVar(&o.workers, "Workers", 0, "")
	fs.IntVar(&o.maxSizeMB, "MaxSizeMB", 100, "")
	fs.StringVar(&o.root, "Root", "", "") // тека DocScan (тести); без нього — тека docscan.exe
	fs.StringVar(&o.decrypt, "Decrypt", "", "")
	fs.StringVar(&o.out, "Out", "", "")
	help := fs.Bool("help", false, "")
	fs.BoolVar(help, "h", false, "")
	fs.BoolVar(help, "?", false, "")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *help || len(args) == 0 {
		return nil, flag.ErrHelp
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	o.paths = paths.vals
	if o.decrypt != "" {
		return o, nil
	}
	switch {
	case !o.docs && len(o.paths) == 0:
		return nil, fmt.Errorf("what to scan: -ScanDocs or -ScanPath <path>")
	case o.docs && len(o.paths) > 0:
		return nil, fmt.Errorf("-ScanDocs and -ScanPath together: choose one")
	case o.detect && o.disarm:
		return nil, fmt.Errorf("-Detect and -Disarm together: choose one")
	case !o.detect && !o.disarm:
		fmt.Fprintln(out, "no -Detect / -Disarm given: report only (-Detect)")
		o.detect = true
	}
	return o, nil
}

func portableMain(args []string, out io.Writer) int {
	o, err := parsePortable(args, out)
	if err == flag.ErrHelp {
		fmt.Fprintln(out, portableUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(out, "ERROR:", err)
		fmt.Fprintln(out, portableUsage)
		return 2
	}
	if o.decrypt != "" {
		return portableDecrypt(o.decrypt, o.out, out)
	}
	root := o.root
	if root == "" {
		exe, err := os.Executable()
		if err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err != nil {
			fmt.Fprintln(out, "ERROR: where is docscan.exe:", err)
			return 1
		}
		root = filepath.Dir(exe)
	}
	if a, err := filepath.Abs(root); err == nil {
		root = a
	}
	yara := filepath.Join(root, "bin", osname.Yara())
	rules := filepath.Join(root, "rules", "docscan-index.yar")
	for _, p := range []string{yara, rules} {
		if !isFile(p) {
			fmt.Fprintf(out, "ERROR: %s is missing - the DocScan folder is not complete (make it with make-portable.ps1)\n", p)
			return 1
		}
	}
	host := hostName()
	run := filepath.Join(root, "results", safeName(host)+"_"+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(run, 0o755); err != nil {
		fmt.Fprintf(out, "ERROR: cannot write to %s (write-protected stick?): %v\n", root, err)
		return 1
	}
	cargs := []string{"-Yara", yara, "-Rules", rules, "-OutDir", run,
		"-BackupDir", filepath.Join(run, "quarantine"), "-MacroDir", filepath.Join(run, "macros"),
		"-Settings", filepath.Join(run, "settings.json"), // немає — діють лише ці параметри
		"-CriticalOut", filepath.Join(run, "critical", "critical.json"), // третій прохід не вмикається (без -CriticalRules)
		"-MaxSizeMB", fmt.Sprint(o.maxSizeMB)}
	if o.workers > 0 {
		cargs = append(cargs, "-Workers", fmt.Sprint(o.workers))
	}
	c, err := parseConfig(cargs)
	if err != nil {
		fmt.Fprintln(out, "ERROR:", err)
		return 1
	}
	c.SkipDirs = []string{root + string(filepath.Separator)}
	for _, d := range []string{c.BackupDir, c.MacroDir} {
		os.MkdirAll(d, 0o755)
	}

	w := &Watcher{c: c, host: host, docSet: map[string]bool{}, genSet: map[string]bool{}, portable: true}
	w.log = &Logger{a: &appender{file: filepath.Join(run, "scan.log"), maxBytes: 200 << 20, keep: 1}}
	records := filepath.Join(run, "records.jsonl")
	w.results = &appender{file: records, maxBytes: 1 << 40, keep: 1}
	w.retryFile = filepath.Join(run, "retry.json")
	w.loadSettings()
	w.crit.seen = map[string]bool{}
	for _, e := range c.DocExt {
		w.docSet[e] = true
	}
	for _, e := range c.GenExt {
		w.genSet[e] = true
	}
	w.loadMacroSent()
	action := map[bool]string{true: "detect", false: "disarm"}[o.detect]
	w.log.Log("INFO", "DocScan portable: %s, %s | results: %s", map[bool]string{true: "documents on the local disks", false: strings.Join(o.paths, ", ")}[o.docs], action, run)
	if err := w.prepareRules(); err != nil {
		w.log.Log("ERROR", "%v", err)
		return 1
	}

	p := newPool(w)
	p.resize(max(1, runtime.NumCPU()/2))
	var overflow atomic.Bool
	co := newCoordinator(w, p, make(chan fsEvent), &overflow)
	stop := make(chan os.Signal, 2)
	var final *scanRun
	co.onFinish = func(s scanRun) { final = &s; stop <- os.Interrupt }

	q := scanReq{Kind: "path", Paths: o.paths, By: "portable:" + strings.TrimPrefix(cliUser(), "cli:"), Detect: o.detect}
	if o.docs {
		q.Kind, q.Paths = "docs", nil
	} else {
		for i, s := range q.Paths {
			if a, err := filepath.Abs(s); err == nil && !(len(s) == 2 && s[1] == ':') {
				q.Paths[i] = a
			}
		}
	}
	co.startScan(q, "")
	if len(co.sc.order) == 0 { // запит відхилено (немає що сканувати) — причина в історії
		if h := readScanHistory(co.sc.dir); len(h) > 0 {
			final = &h[0]
		}
		code := portableReport(w, final, run, records, action, out)
		if code == 0 {
			code = 1
		}
		return code
	}
	id := co.sc.order[0]

	// Ctrl+C: зупинити скан (звіт про перевірене), вдруге — вийти одразу
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		fmt.Fprintln(out, "stopping the scan (Ctrl+C again - exit at once) ...")
		os.WriteFile(filepath.Join(co.sc.dir, "cancel-"+id), []byte("Ctrl+C"), 0o644)
		<-sig
		os.Exit(130)
	}()
	done := make(chan struct{})
	go portableProgress(co.sc.dir, id, out, done)
	co.loop(stop)
	close(done)
	signal.Stop(sig)
	os.Remove(filepath.Join(run, "rules.yarc"))
	os.Remove(w.retryFile)
	return portableReport(w, final, run, records, action, out)
}

func portableProgress(dir, id string, out io.Writer, done <-chan struct{}) {
	last := ""
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		if st := readScanStatus(dir); st != nil {
			for _, r := range st.Active {
				if r.ID == id {
					l := fmt.Sprintf("progress: found %d, scanned %d, already checked %d, threats %d, errors %d, %ds",
						r.Found, r.Scanned, r.Cached, r.Hits, r.Errors, r.Seconds)
					if l != last {
						fmt.Fprintln(out, l)
						last = l
					}
				}
			}
		}
	}
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
	if s == "" {
		return "PC"
	}
	return s
}

// ---------------------------------------------------------------- звіт

type portableRec struct {
	Verdict string     `json:"verdict"`
	DocFile DocFile    `json:"docfile"`
	Summary string     `json:"summary"`
	Disarm  string     `json:"disarm"`
	Macro   *MacroInfo `json:"macro"`
}

type portableSummary struct {
	Tool     string            `json:"tool"`
	Host     string            `json:"host"`
	User     string            `json:"user"`
	Kind     string            `json:"kind"` // docs | path
	Paths    []string          `json:"paths"`
	Action   string            `json:"action"` // detect | disarm
	State    string            `json:"state"`  // done | cancelled | failed
	Started  string            `json:"started"`
	Finished string            `json:"finished"`
	Seconds  int               `json:"seconds"`
	Found    int64             `json:"found"`
	Scanned  int               `json:"scanned"`
	Cached   int               `json:"cached"`
	Threats  int               `json:"threats"`
	High     int               `json:"high"`
	Medium   int               `json:"medium"`
	Errors   int               `json:"errors"`
	Skipped  int               `json:"skipped"`
	Note     string            `json:"note,omitempty"`
	Records  []json.RawMessage `json:"records"` // HIGH / MEDIUM: записи у форматі docscan-results.json
}

func portableReport(w *Watcher, r *scanRun, run, records, action string, out io.Writer) int {
	if r == nil {
		r = &scanRun{State: "failed", Note: "the scan did not start"}
	}
	s := portableSummary{Tool: "DocScan portable", Host: w.host, User: strings.TrimPrefix(cliUser(), "cli:"),
		Kind: r.Kind, Paths: r.Paths, Action: action, State: r.State, Started: r.Started, Finished: r.Finished,
		Seconds: r.Seconds, Found: r.Found, Scanned: r.Scanned, Cached: r.Cached, Threats: r.Hits,
		Errors: r.Errors, Skipped: r.Skipped, Note: r.Note, Records: []json.RawMessage{}}
	if s.Paths == nil {
		s.Paths = []string{}
	}
	var recs []portableRec
	if f, err := os.Open(records); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			b := append([]byte(nil), sc.Bytes()...)
			var pr portableRec
			if len(b) == 0 || json.Unmarshal(b, &pr) != nil {
				continue
			}
			s.Records = append(s.Records, b)
			recs = append(recs, pr)
			switch pr.Verdict {
			case "HIGH":
				s.High++
			case "MEDIUM":
				s.Medium++
			}
		}
		f.Close()
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	jerr := os.WriteFile(filepath.Join(run, "report.json"), b, 0o644)
	terr := os.WriteFile(filepath.Join(run, "report.txt"), []byte("\ufeff"+strings.ReplaceAll(portableText(s, recs, run), "\n", "\r\n")), 0o644)
	if jerr == nil && terr == nil {
		os.Remove(records)
	} else {
		fmt.Fprintln(out, "ERROR: cannot write the report:", jerr, terr)
	}
	fmt.Fprintf(out, "\n%s: found %d, scanned %d, already checked %d, threats %d (HIGH %d, MEDIUM %d), errors %d, skipped %d, %ds\n",
		map[string]string{"done": "DONE", "cancelled": "STOPPED", "failed": "FAILED"}[s.State], s.Found, s.Scanned, s.Cached, s.Threats, s.High, s.Medium, s.Errors, s.Skipped, s.Seconds)
	if s.Note != "" {
		fmt.Fprintln(out, "note:", s.Note)
	}
	for _, pr := range recs {
		fmt.Fprintf(out, "  %-6s %s\n", pr.Verdict, pr.DocFile.Path)
	}
	fmt.Fprintln(out, "report:", filepath.Join(run, "report.txt"))
	switch {
	case s.State == "failed":
		return 1
	case s.Threats > 0 || len(recs) > 0:
		return 3
	case s.State == "cancelled":
		return 4
	}
	return 0
}

func portableText(s portableSummary, recs []portableRec, run string) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("DocScan — портативна перевірка документів")
	p("==========================================")
	p("ПК:            %s", s.Host)
	p("Користувач:    %s", s.User)
	p("Початок:       %s", s.Started)
	p("Кінець:        %s (%d с)", s.Finished, s.Seconds)
	what := "документи на локальних дисках " + strings.Join(s.Paths, ", ")
	if s.Kind == "path" {
		what = strings.Join(s.Paths, ", ")
	}
	p("Що перевірено: %s", what)
	p("Дія:           %s", map[string]string{"detect": "лише виявлення (файли не змінювались)",
		"disarm": "виявлення і знешкодження (оригінали — у quarantine\\ цієї теки)"}[s.Action])
	p("Стан:          %s", map[string]string{"done": "завершено", "cancelled": "зупинено до кінця (Ctrl+C) — перевірено не все",
		"failed": "не виконано"}[s.State])
	if s.Note != "" {
		p("Примітки:      %s", s.Note)
	}
	p("")
	p("Знайдено файлів: %d, перевірено: %d, уже перевірені раніше цими правилами: %d", s.Found, s.Scanned, s.Cached)
	p("Загрози: %d (HIGH %d, MEDIUM %d); помилок: %d, пропущено: %d (подробиці — scan.log)", s.Threats, s.High, s.Medium, s.Errors, s.Skipped)
	p("")
	if len(recs) == 0 {
		p("Загроз не знайдено.")
		return b.String()
	}
	sort.SliceStable(recs, func(i, j int) bool { return rank[recs[i].Verdict] > rank[recs[j].Verdict] })
	p("ЗНАЙДЕНІ ЗАГРОЗИ")
	p("----------------")
	for i, r := range recs {
		p("%d. %s  %s", i+1, r.Verdict, r.DocFile.Path)
		if r.DocFile.Sha256 != "" {
			p("   sha256: %s", r.DocFile.Sha256)
		}
		if r.Summary != "" {
			p("   Що знайдено: %s", r.Summary)
		}
		switch {
		case r.Disarm == "":
			p("   Дія: лише виявлено, файл не змінено")
		case r.Disarm == "detect-only" || strings.HasPrefix(r.Disarm, "detect"):
			p("   Дія: лише виявлено (%s)", r.Disarm)
		case strings.HasPrefix(r.Disarm, "failed"):
			p("   Дія: НЕ знешкоджено (%s) — файл відкритий іншою програмою або без прав; перевірте вручну", r.Disarm)
		case r.Disarm == "quarantined":
			p("   Дія: файл перенесено в карантин (quarantine\\ цієї теки)")
		default:
			p("   Дія: знешкоджено (%s); оригінал — у quarantine\\ цієї теки (docscan.exe -Decrypt <файл> -Out <куди>)", r.Disarm)
		}
		if r.Macro != nil && r.Macro.File != "" {
			f := r.Macro.File
			if rel, err := filepath.Rel(run, f); err == nil && !strings.HasPrefix(rel, "..") {
				f = rel
			}
			p("   Код макросу: %s (зашифровано: docscan.exe -Decrypt <файл> -Out <куди>)", f)
		}
		p("")
	}
	return b.String()
}

// portableDecrypt — розшифрувати збережений файл (карантин, код макросу, звіт про об'єкти); відкритий — як є.
func portableDecrypt(in, dst string, out io.Writer) int {
	b, err := dsenc.ReadFile(in)
	if err != nil {
		fmt.Fprintln(out, "ERROR:", err)
		return 1
	}
	if dst == "" {
		out.Write(b)
		return 0
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // не перезаписувати наявний файл
	if err != nil {
		fmt.Fprintln(out, "ERROR:", err)
		return 1
	}
	if _, err = f.Write(b); err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err != nil {
		os.Remove(dst)
		fmt.Fprintln(out, "ERROR:", err)
		return 1
	}
	fmt.Fprintf(out, "decrypted: %s -> %s (%d bytes)\n", in, dst, len(b))
	return 0
}
