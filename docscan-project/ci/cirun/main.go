// cirun — публікація проєкту DocScan з цього Mac (VS Code ▷ / Cmd+Shift+B).
//
// Проєкт і тести розділені: тести, тестові дані й повний прогін (зокрема зі справжнім шкідливим ПЗ і фазингом) —
// у github.com/rifatismailov/docscan-test-vectors, на окремому ПК у Windows Sandbox. cirun лише публікує:
//
//	go run -C docscan-project/ci/cirun . [-m "повідомлення"] [--no-push]
//	    коміт локальних змін (з перевіркою безпеки для публічного репозиторію) -> git push на GitHub
//	go run -C docscan-project/ci/cirun . release <тека> [--bump patch|minor|major]
//	    реліз vX.Y.Z на GitHub з пакета, який пройшов повний прогін у пісочниці зеленим (gate.go)
//	go run -C docscan-project/ci/cirun . rules-release --dir <yara-docscan-rules> --critical <docscan-critical> [--dry-run]
//	    перевірка і підписаний реліз правил (rules_release.go)
//	go run -C docscan-project/ci/cirun . rules [latest|vX.Y.Z]
//	    реліз правил (підпис перевірено) -> docscan-project/rules/ для перевірок на цьому Mac (у git правил немає)
//	go run -C docscan-project/ci/cirun . --plan
//	    конфіг, секрети (без значень), GitHub і gh
//
// Налаштування — docscan-project/ci/config.yaml (не в git; зразок — config.example.yaml). Паролів у
// конфігу немає: посилання keepassxc:/env: розгортає config.Resolver.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"docscan/cirun/config"
	"docscan/cirun/deploy"
	"docscan/cirun/gitops"
	"docscan/cirun/rulesrc"
)

func say(format string, a ...any) { fmt.Printf(format+"\n", a...) }

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func main() {
	// "go run -C docscan-project/ci/cirun ." стартує в теці модуля: працюємо з кореня репозиторію
	if err := os.Chdir(gitops.MustGit("rev-parse", "--show-toplevel")); err != nil {
		die("%v", err)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "rules-release":
			os.Exit(cmdRulesRelease(os.Args[2:]))
		case "release":
			os.Exit(cmdRelease(os.Args[2:]))
		case "rules":
			os.Exit(cmdRules(os.Args[2:]))
		}
	}

	cfgPath := flag.String("config", "docscan-project/ci/config.yaml", "configuration file")
	msg := flag.String("m", "", "commit message for the auto-commit")
	flag.StringVar(msg, "message", "", "same as -m")
	noPush := flag.Bool("no-push", false, "commit only, do not git push to GitHub")
	plan := flag.Bool("plan", false, "check config, secrets, GitHub and gh; change nothing")
	flag.Parse()

	cfg := loadConfig(*cfgPath)
	if *plan {
		os.Exit(showPlan(cfg))
	}
	message := *msg
	if message == "" {
		message = cfg.Repo.Message
	}
	sha, err := gitops.CommitIfNeeded(message, say)
	if err != nil {
		die("%v", err)
	}
	if *noPush {
		result(true, "COMMITTED "+sha[:8]+" (not pushed: --no-push)")
		return
	}
	err = publishCommit(cfg, sha)
	result(err == nil, map[bool]string{true: "PUSHED " + sha[:8], false: fmt.Sprint("NOT pushed: ", err)}[err == nil])
}

func loadConfig(path string) *config.Config {
	cfg, err := config.Load(path)
	if err != nil {
		die("%v\n(create it from docscan-project/ci/config.example.yaml)", err)
	}
	return cfg
}

// publishCommit: перевірка безпеки всього, що додадуть коміти до гілки на GitHub (не лише останнього автокоміту),
// потім git push поточної гілки.
func publishCommit(cfg *config.Config, sha string) error {
	branch := gitops.MustGit("rev-parse", "--abbrev-ref", "HEAD")
	remote := cfg.Push.Remote
	base := ""
	if _, err := gitops.Git("fetch", "-q", remote, branch); err == nil {
		base, _ = gitops.Git("rev-parse", "FETCH_HEAD")
	}
	if p := gitops.SafetyCheckRange(base, sha); len(p) > 0 {
		return fmt.Errorf("safety check of the commits to publish:\n  %s", strings.Join(p, "\n  "))
	}
	say("git push %s %s (%s)", remote, branch, sha[:8])
	return gitops.Push(remote, branch)
}

// cmdRelease — cirun release <тека>: реліз з пакета, що пройшов повний прогін у пісочниці (gate.go).
func cmdRelease(args []string) int {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	cfgPath := fs.String("config", "docscan-project/ci/config.yaml", "configuration file")
	bump := fs.String("bump", "patch", "release number part to increase: patch (v1.0.1), minor (v1.1.0) or major (v2.0.0)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: cirun release [--bump patch|minor|major] <dir with DocScan-<version>.zip, build.json, summary.txt>")
		fs.PrintDefaults()
	}
	// тека може стояти і перед прапорцями
	var dir string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir, args = args[0], args[1:]
	}
	fs.Parse(args)
	if dir == "" && fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	if dir == "" {
		fs.Usage()
		return 2
	}
	cfg := loadConfig(*cfgPath)
	pkg, ver, err := deploy.FullPackage(dir)
	var sha, verified string
	if err == nil {
		sha, verified, err = sandboxGate(dir, ver)
	}
	if err == nil {
		say("package %s: the sandbox run is green (commit %s)", pkg, sha[:8])
		err = onGitHub(cfg, sha)
	}
	if err != nil {
		say("! release: %v", err)
		result(false, "NOT released")
	}
	tail := doRelease(cfg, dir, sha, *bump, verified)
	result(!strings.HasPrefix(tail, "NOT"), tail)
	return 0
}

// cmdRules — cirun rules [версія]: реліз yara-docscan-rules (перевірка підпису) -> docscan-project/rules/.
func cmdRules(args []string) int {
	ver := "latest"
	if len(args) > 0 {
		ver = args[0]
	}
	r, err := rulesrc.Fetch(ver, config.ExpandHome("~/docscan-ci/rules"))
	if err == nil {
		err = r.Materialize(rulesrc.TreeDir)
	}
	if err != nil {
		say("! rules: %v", err)
		return 1
	}
	say("rules %s (github.com/%s, signature checked) -> %s", r.Version, rulesrc.Repo, rulesrc.TreeDir)
	return 0
}

// onGitHub — коміт sha уже є в гілці push.remote/<поточна гілка>: реліз ставить тег на опублікований код.
func onGitHub(cfg *config.Config, sha string) error {
	branch := gitops.MustGit("rev-parse", "--abbrev-ref", "HEAD")
	if _, err := gitops.Git("fetch", "-q", cfg.Push.Remote, branch); err != nil {
		return fmt.Errorf("git fetch %s %s: %v", cfg.Push.Remote, branch, err)
	}
	if _, err := gitops.Git("merge-base", "--is-ancestor", sha, "FETCH_HEAD"); err != nil {
		return fmt.Errorf("commit %s is not on GitHub (%s/%s) - push it first", sha[:8], cfg.Push.Remote, branch)
	}
	return nil
}

// doRelease: пакет -> активи релізу -> підписаний маніфест -> gh release create -> перевірка завантаження.
func doRelease(cfg *config.Config, dir, sha, bump, verified string) string {
	repo := cfg.Release.Repo
	if repo == "" {
		u, _ := gitops.Git("remote", "get-url", cfg.Push.Remote)
		repo = deploy.RepoFromRemote(u)
	}
	if repo == "" {
		say("! release: no GitHub repository (release.repo or a github.com push remote)")
		return "NOT released"
	}
	tag, existing, err := deploy.ReleaseTag(repo, sha, bump)
	if err != nil {
		say("! release: %v", err)
		return "NOT released"
	}
	if existing {
		say("commit %s is already released as %s", sha[:8], tag)
	}
	r, err := deploy.Prepare(dir, repo, tag)
	if err == nil {
		r.Extra = verified
		// підписаний маніфест: без нього updater на ПК реліз не прийме
		var seed string
		if seed, err = config.NewResolver(cfg.Secrets).Get(cfg.Release.SigningKeyRef); err == nil {
			err = r.Sign(sha, seed)
		}
	}
	if err == nil {
		err = r.Publish(sha, say)
	}
	if err != nil {
		say("! release: %v", err)
		return "NOT released"
	}
	return "RELEASED " + r.Tag
}

// result друкує RESULT і виходить з кодом 0/1.
func result(ok bool, text string) {
	say("\nRESULT: %s", text)
	if !ok {
		os.Exit(1)
	}
}

// showPlan — --plan: конфіг, посилання на секрети (без значень), GitHub і gh.
func showPlan(cfg *config.Config) int {
	bad := 0
	say("config: %s", cfg.Path)
	if _, err := config.NewResolver(cfg.Secrets).Get(cfg.Release.SigningKeyRef); err != nil {
		say("  signing  %-40s ERROR %v", cfg.Release.SigningKeyRef, err)
		bad++
	} else {
		say("  signing  %-40s ok", cfg.Release.SigningKeyRef)
	}
	url, _ := gitops.Git("remote", "get-url", cfg.Push.Remote)
	state := "reachable"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--heads", cfg.Push.Remote)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if err := cmd.Run(); err != nil {
		state = "NOT reachable (" + err.Error() + ")"
		bad++
	}
	cancel()
	say("  push     %s (%s)  %s", cfg.Push.Remote, url, state)
	if out, err := exec.Command("gh", "auth", "status").CombinedOutput(); err != nil {
		say("  release  gh not logged in - release will fail: %s", strings.TrimSpace(string(out)))
		bad++
	} else {
		say("  release  gh logged in")
	}
	if bad > 0 {
		say("\n%d problem(s) found", bad)
		return 1
	}
	return 0
}
