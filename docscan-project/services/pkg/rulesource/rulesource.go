// Package rulesource — where a PC takes its rules from, one rule for the updater and the web
// (docscan-project/DOCSCAN.md#updater): rules.mirror.url if set; otherwise an explicitly different rules.github.repo;
// otherwise the default base, the edition full of Anthophila_Pollen (old configs with rules.github.repo =
// DefaultRepo, written by installers before 2026-12-21, count as "not set").
package rulesource

// DefaultRepo — GitHub repository with the rules releases (the source of Anthophila_Hive; a PC takes it only when
// rules.github.repo is set to it explicitly together with rules.mirror.url = "github").
const DefaultRepo = "rifatismailov/yara-docscan-rules"

// DefaultMirror — the default rules base: the edition full of Anthophila_Pollen (detection + critical rules).
const DefaultMirror = "https://raw.githubusercontent.com/rifatismailov/Anthophila_Pollen/main/full"

// DefaultName — how the pages name DefaultMirror.
const DefaultName = "Anthophila_Pollen full (GitHub)"

// Mirror — the rules mirror in effect for rules.mirror.url / rules.github.repo of updater.json; isDefault: the
// default base is used because nothing else is set. "" = rules from the GitHub releases of githubRepo.
func Mirror(mirrorURL, githubRepo string) (url string, isDefault bool) {
	if mirrorURL != "" {
		return mirrorURL, false
	}
	if githubRepo == "" || githubRepo == DefaultRepo {
		return DefaultMirror, true
	}
	return "", false
}
