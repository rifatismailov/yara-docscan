package orglists

import (
	"strings"
	"testing"
)

var shaA, shaB = strings.Repeat("ab", 32), strings.Repeat("cd", 32)

func TestParse(t *testing.T) {
	ok := "\ufeff" + `{"schema": 1, "serial": 7, "description": "x", "entries": [
	  {"sha256": "` + strings.ToUpper(shaA) + `", "comment": "own app", "added": "2026-12-22", "by": "admin"},
	  {"sha256": "` + shaB + `"}]}`
	l, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 2 || l.Entries[0].SHA256 != shaA || l.Serial != 7 || len(l.Ignored) != 0 {
		t.Fatalf("not normalised: %+v", l)
	}
	if _, err := ParseNew([]byte(ok)); err != nil {
		t.Fatalf("a sha256-only list is a valid new list: %v", err)
	}
	bad := map[string]string{
		"schema":          `{"schema": 2, "entries": []}`,
		"unknown field":   `{"schema": 1, "entries": [{"sha256": "` + shaA + `", "action": "x"}]}`,
		"top field":       `{"schema": 1, "entry": []}`,
		"empty entry":     `{"schema": 1, "entries": [{"comment": "x"}]}`,
		"bad sha":         `{"schema": 1, "entries": [{"sha256": "1234"}]}`,
		"negative serial": `{"schema": 1, "serial": -1, "entries": []}`,
		"trailing data":   `{"schema": 1, "entries": []} {}`,
	}
	for name, c := range bad {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// старі підписані списки (path / lnk_target): читаються, але діють лише записи з sha256; новий список таких не приймає
func TestOldEntries(t *testing.T) {
	old := `{"schema": 1, "entries": [
	  {"path": "C:\\Users\\*\\Desktop\\App*.lnk", "lnk_target": "\\\\fileserver\\BIN\\"},
	  {"path": "C:\\Tools\\app.exe", "sha256": "` + shaA + `"},
	  {"sha256": "` + shaB + `"}]}`
	l, err := Parse([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 2 || len(l.Ignored) != 2 || l.Entries[0].SHA256 != shaA {
		t.Fatalf("entries %+v ignored %q", l.Entries, l.Ignored)
	}
	if _, err := ParseNew([]byte(old)); err == nil || !strings.Contains(err.Error(), "path") {
		t.Fatalf("a new list with path / lnk_target: %v", err)
	}
}

func TestAllow(t *testing.T) {
	l := &List{Schema: Schema, Entries: []Entry{{SHA256: shaA}, {SHA256: shaB}}}
	for sha, want := range map[string]int{shaB: 1, strings.ToUpper(shaA): 0, strings.Repeat("ef", 32): -1, "": -1} {
		if got := Allow(l, sha); got != want {
			t.Errorf("Allow(%q) = %d, want %d", sha, got, want)
		}
	}
	if Allow(nil, shaA) != -1 {
		t.Error("nil list")
	}
}
