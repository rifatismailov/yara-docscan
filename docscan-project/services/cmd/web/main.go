// docscan-web — веб-інтерфейс DocScan на самому ПК (опис: docscan-project/DOCSCAN.md#web): https://docscan.localhost/
// (порт 443, якщо вільний) і завжди https://127.0.0.1:8741/ (запасна адреса),
// служба Windows DocScanWeb (SYSTEM). Слухає лише loopback; HTTPS із сертифікатом у сховищі сертифікатів Windows
// (ключ без права експорту), довіреним у Windows; вхід — лише адміністратор цього ПК із власного сеансу Windows
// і з його паролем Windows (перевіряє Windows, DocScan паролів не зберігає).
//
//	docscan-web.exe [-DataDir C:\ProgramData\DocScan] [-InstallDir <тека над web\>] [-Listen 127.0.0.1:8741] [-NameListen 127.0.0.1:443|""]
//	docscan-web.exe -InitTLS          # сертифікат і ключ (install.ps1): новий, якщо немає або закінчується
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"docscan/services/pkg/winsvc"
)

// ServiceName — служба Windows веб-інтерфейсу.
const ServiceName = "DocScanWeb"

// DefaultListen — адреса за замовчуванням (працює завжди).
const DefaultListen = "127.0.0.1:8741"

// WebName — ім'я веб-інтерфейсу. Зона .localhost зарезервована (RFC 6761): Chrome, Edge, Firefox самі відкривають
// *.localhost на 127.0.0.1 — без hosts і DNS, і в мережу це ім'я не піде.
const WebName = "docscan.localhost"

// DefaultNameListen — порт 443 для https://docscan.localhost/ без номера порту. Зайнятий (IIS, RD Web, проксі) —
// веб лишається на DefaultListen; "" — не пробувати (install.ps1 -NoWeb443).
const DefaultNameListen = "127.0.0.1:443"

func main() {
	exe, _ := os.Executable()
	dataDir := flag.String("DataDir", `C:\ProgramData\DocScan`, "DocScan data folder")
	installDir := flag.String("InstallDir", filepath.Dir(filepath.Dir(exe)), "DocScan program folder")
	listen := flag.String("Listen", DefaultListen, "address (loopback only)")
	nameListen := flag.String("NameListen", DefaultNameListen, "second address (port 443) for https://"+WebName+"/; empty = off")
	initTLS := flag.Bool("InitTLS", false, "create the HTTPS certificate and key if missing or expiring, then exit")
	// застарілі (вхід тепер обліковим записом Windows): приймаються, нічого не роблять — старі install.ps1 / команди
	initAuth := flag.Bool("InitAuth", false, "obsolete: sign-in is with a Windows account; does nothing")
	reset := flag.Bool("ResetPassword", false, "obsolete: sign-in is with a Windows account; does nothing")
	flag.Parse()
	p := paths{data: *dataDir, install: *installDir}

	switch {
	case *initTLS:
		os.Exit(cmdInitTLS(p))
	case *initAuth || *reset:
		fmt.Println("not needed: sign in with the Windows account of an administrator of this PC")
		os.Exit(0)
	}
	for _, a := range []string{*listen, *nameListen} {
		if a != "" && !loopback(a) {
			fmt.Fprintf(os.Stderr, "%s: the web interface listens on 127.0.0.1 only\n", a)
			os.Exit(2)
		}
	}
	body := func(stop <-chan os.Signal) int { return serve(p, *listen, *nameListen, stop) }
	if ok, code := winsvc.Run(ServiceName, body); ok {
		os.Exit(code)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	os.Exit(body(stop))
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

func cmdInitTLS(p paths) int {
	os.MkdirAll(p.web(), 0o700)
	thumb, made, err := ensureCert(p, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 1
	}
	// install.ps1 reads this line: cert <der file> <sha1 thumbprint> new|kept
	fmt.Printf("cert %s %s %s\n", p.certDER(), thumb, map[bool]string{true: "new", false: "kept"}[made])
	return 0
}

// webURL — адреса вебу для людей: на порту 443 — без номера порту.
func webURL(port string) string {
	if port == "443" {
		return "https://" + WebName + "/"
	}
	return "https://" + WebName + ":" + port + "/"
}

func serve(p paths, listen, nameListen string, stop <-chan os.Signal) int {
	lg := newLogger(p.webLog())
	cert, err := certs.load(p)
	if err != nil {
		lg.Log("ERROR", "certificate: %v (install.ps1 creates it: docscan-web.exe -InitTLS)", err)
		return 1
	}
	s, err := newServer(p, listen, lg)
	if err != nil {
		lg.Log("ERROR", "%v", err)
		return 1
	}
	srv := &http.Server{Addr: listen, Handler: s, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		lg.Log("ERROR", "%v", err)
		return 1
	}
	errc := make(chan error, 2)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	_, port, _ := net.SplitHostPort(listen)
	u := webURL(port)
	if nameListen != "" && nameListen != listen {
		// 443 — не обов'язковий: зайнятий іншою програмою — лише попередження, веб працює на listen
		if ln2, err := net.Listen("tcp", nameListen); err != nil {
			lg.Log("WARN", "%s busy (%v): %s only", nameListen, err, u)
		} else {
			go func() { errc <- srv.ServeTLS(ln2, "", "") }()
			_, p2, _ := net.SplitHostPort(nameListen)
			u = webURL(p2)
		}
	}
	// адреса, на якій веб справді працює (install.ps1 показує її)
	writeFileAtomic(p.webURL(), []byte(u+"\r\n"), 0o644)
	lg.Log("INFO", "start: %s (also https://%s/)", u, listen)
	removeOldAuth(p, lg)
	select {
	case err := <-errc:
		lg.Log("ERROR", "%v", err)
		return 1
	case <-stop:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		lg.Log("INFO", "stopped")
		return 0
	}
}

// removeOldAuth — файли входу версій до 2026-12 (власний пароль admin): тепер вхід обліковим записом Windows.
func removeOldAuth(p paths, lg *logger) {
	for _, f := range []string{p.authFile(), p.initialPw()} {
		if err := os.Remove(f); err == nil {
			lg.Log("INFO", "removed %s: sign-in is with a Windows account now", f)
		}
	}
}
