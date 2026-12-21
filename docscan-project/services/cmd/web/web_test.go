package main

import (
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testPaths(t *testing.T) paths {
	clearTestCerts()
	d := t.TempDir()
	p := paths{data: filepath.Join(d, "data"), install: filepath.Join(d, "prog")}
	for _, x := range []string{p.web(), p.results(), filepath.Join(p.install, "rules")} {
		os.MkdirAll(x, 0o755)
	}
	os.WriteFile(filepath.Join(p.install, "VERSION.txt"), []byte("DocScan v1.0.8 (build test)\r\n"), 0o644)
	os.WriteFile(filepath.Join(p.install, "rules", "VERSION.txt"), []byte("DocScan rules v1.0.5 (commit x)\r\n"), 0o644)
	return p
}

func TestCert(t *testing.T) {
	p := testPaths(t)
	th, made, err := ensureCert(p, time.Now())
	if err != nil || !made || len(th) != 40 {
		t.Fatalf("ensureCert: %v %v %q", err, made, th)
	}
	b, _ := os.ReadFile(p.certDER())
	c, err := x509.ParseCertificate(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsCA || c.Subject.CommonName != CertCN || len(c.IPAddresses) != 2 || c.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("certificate: CA %v, CN %q, IPs %v", c.IsCA, c.Subject.CommonName, c.IPAddresses)
	}
	if err := c.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if c.VerifyHostname("example.org") == nil {
		t.Fatal("the certificate must not be valid for other names")
	}
	th2, made2, _ := ensureCert(p, time.Now())
	if made2 || th2 != th {
		t.Fatal("a valid certificate must be kept")
	}
	// close to the end -> a new one
	if _, made3, _ := ensureCert(p, time.Now().Add(certLife-30*24*time.Hour)); !made3 {
		t.Fatal("an expiring certificate must be replaced")
	}
}

// every page renders (a template error would only reach web.log)
func TestPagesRender(t *testing.T) {
	_, p, do := signedIn(t)
	appendLine(p.resultsLog(), []byte(`{"timestamp":"`+time.Now().Format("2006-01-02T15:04:05.000-07:00")+`","event":"Created","verdict":"HIGH","disarm":"quarantined","docfile":{"path":"C:\\Users\\a\\Downloads\\AnyDesk.exe","name":"AnyDesk.exe"},"list":{"list":"black","by":"path","comment":"banned"}}`+"\n"))
	os.WriteFile(filepath.Join(p.results(), "watcher.log"), []byte("2026-11-23 10:00:00 [INFO] start: watching C:\\Users\r\n"), 0o644)
	if w := do("GET", "/", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "DocScan v1.0.8") || !strings.Contains(w.Body.String(), testAccount) {
		t.Fatalf("status: %d", w.Code)
	}
	det := do("GET", "/detections", nil).Body.String()
	if !strings.Contains(det, "AnyDesk.exe") || !regexp.MustCompile(`/record\?f=0&(amp;)?o=`).MatchString(det) {
		t.Fatalf("detections page:\n%s", det)
	}
	off := regexp.MustCompile(`/record\?f=0&(?:amp;)?o=(\d+)`).FindStringSubmatch(det)[1]
	if w := do("GET", "/record?f=0&o="+off, nil); !strings.Contains(w.Body.String(), "banned") || !strings.Contains(w.Body.String(), "&#34;disarm&#34;: &#34;quarantined&#34;") {
		t.Fatalf("record page:\n%s", w.Body.String())
	}
	do("POST", "/mode", url.Values{"mode": {"detect"}}) // a record of an admin action, by the signed-in account
	if w := do("GET", "/detections?admin=1", nil); !strings.Contains(w.Body.String(), "watcher-settings") || !strings.Contains(w.Body.String(), "tester") {
		t.Fatal("admin actions page")
	}
	if w := do("GET", "/logs?which=watcher", nil); !strings.Contains(w.Body.String(), "start: watching") {
		t.Fatal("logs page")
	}
	for _, pg := range []string{"/mode", "/exceptions", "/quarantine", "/updates", "/scan", "/objects"} {
		if w := do("GET", pg, nil); w.Code != 200 {
			t.Errorf("%s: %d", pg, w.Code)
		}
	}
	if l, _ := os.ReadFile(p.webLog()); strings.Contains(string(l), "template") {
		t.Fatalf("template error: %s", l)
	}
}

func TestLimiter(t *testing.T) {
	l := &limiter{}
	now := time.Now()
	for i := 0; i < 3; i++ {
		if l.wait(now) > 0 {
			t.Fatal("blocked too early")
		}
		l.fail(now)
	}
	if l.wait(now) == 0 {
		t.Fatal("not blocked after 3 failures")
	}
	if l.wait(now.Add(2*time.Second)) > 0 {
		t.Fatal("still blocked after the wait")
	}
	for i := 0; i < 30; i++ {
		l.fail(now)
	}
	if l.wait(now.Add(15*time.Minute+time.Second)) > 0 {
		t.Fatal("the wait must not exceed 15 min")
	}
	l.ok()
	if l.wait(now) > 0 {
		t.Fatal("success must reset")
	}
}

// records from the current and the rotated results file, newest first, filters, the record page
func TestRecords(t *testing.T) {
	p := testPaths(t)
	now := time.Now()
	stamp := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02T15:04:05.000-07:00") }
	old := `{"timestamp":"` + stamp(48*time.Hour) + `","event":"Created","verdict":"MEDIUM","docfile":{"path":"C:\\Users\\a\\x.xlsm"},"docscan":{"findings":["MACRO_COM"]}}` + "\n"
	cur := `{"timestamp":"` + stamp(2*time.Hour) + `","event":"Created","verdict":"INFO","docfile":{"path":"C:\\Users\\a\\ok.docx"}}` + "\n" +
		`{"timestamp":"` + stamp(time.Hour) + `","event":"ListSweep","verdict":"HIGH","disarm":"quarantined","docfile":{"path":"C:\\Users\\a\\Downloads\\AnyDesk.exe"},"list":{"list":"black","by":"path","comment":"banned"}}` + "\n" +
		`{"timestamp":"` + stamp(30*time.Minute) + `","event":"Admin","admin":{"user":"admin","action":"login"}}` + "\n"
	os.WriteFile(p.resultsLog()+".1", []byte(old), 0o644)
	os.WriteFile(p.resultsLog(), []byte(cur), 0o644)
	s := &server{p: p}
	recs, n := s.readRecords(filter{}, 0, 10)
	if n != 2 || recs[0].Verdict != "HIGH" || recs[1].Rules[0] != "MACRO_COM" || recs[1].File != 1 {
		t.Fatalf("detections: %d %+v", n, recs)
	}
	if _, n := s.readRecords(filter{verdict: "all"}, 0, 10); n != 3 {
		t.Fatalf("all: %d", n)
	}
	if _, n := s.readRecords(filter{since: now.Add(-24 * time.Hour)}, 0, 10); n != 1 {
		t.Fatalf("24h: %d", n)
	}
	if r, n := s.readRecords(filter{rule: "macro_com", verdict: "all"}, 0, 10); n != 1 || r[0].Path != `C:\Users\a\x.xlsm` {
		t.Fatalf("rule: %d", n)
	}
	if r, n := s.readRecords(filter{admin: true}, 0, 10); n != 1 || r[0].AdminAction != "login" {
		t.Fatalf("admin: %d", n)
	}
	if _, n := s.readRecords(filter{text: "anydesk"}, 0, 10); n != 1 {
		t.Fatalf("text: %d", n)
	}
}
