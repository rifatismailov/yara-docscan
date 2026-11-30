package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// a black list from Anthophila_Hive: the organisation's few entries + 200 000 feed hashes. The page shows the own
// entries, a summary of the feeds and a search - not 200 000 rows - and opens fast.
func TestListsPageBigFeed(t *testing.T) {
	_, p, do := signedIn(t)
	var b strings.Builder
	b.WriteString(`{"schema":1,"serial":20261129010000,"description":"org","entries":[` + "\n")
	b.WriteString(`{"path":"C:\\Users\\*\\Desktop\\**.exe","comment":"no programs on the desktop"},` + "\n")
	b.WriteString(`{"path":"C:\\Users\\*\\Downloads\\*.js","comment":"no scripts in Downloads"},` + "\n")
	b.WriteString(`{"sha256":"` + strings.Repeat("ab", 32) + `","comment":"our own block","by":"admin"}`)
	const n = 200000
	for i := 0; i < n; i++ {
		by, fam := "malwarebazaar", "AgentTesla (exe)"
		if i%4 == 0 {
			by, fam = "threatfox", "Lumma (dll)"
		}
		fmt.Fprintf(&b, ",\n{\"sha256\":\"%064x\",\"comment\":\"%s: %s\",\"added\":\"2026-11-%02d\",\"by\":\"%s\"}", i+1, by, fam, 1+i%28, by)
	}
	b.WriteString("\n]}\n")
	os.MkdirAll(p.listsDir(), 0o755)
	if err := os.WriteFile(p.listFile("black", false), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	do("GET", "/exceptions", nil) // first open: the list is parsed once
	start := time.Now()
	page := do("GET", "/exceptions", nil).Body.String()
	if el := time.Since(start); el > time.Second {
		t.Fatalf("the lists page took %s", el)
	}
	for _, want := range []string{"no programs on the desktop", "our own block", "200000 записів", "malwarebazaar", "150000", "threatfox", "50000"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page has no %q", want)
		}
	}
	if strings.Contains(page, fmt.Sprintf("%064x", 777)) || len(page) > 300000 {
		t.Fatalf("feed entries are listed in full (%d bytes)", len(page))
	}

	// search: by a hash - exactly one; by a family - paged by 100
	r := do("GET", "/exceptions?fq="+fmt.Sprintf("%064x", 777), nil).Body.String()
	if !strings.Contains(r, fmt.Sprintf("%064x", 777)) || !strings.Contains(r, "Знайдено 1") {
		t.Fatal("search by sha256: the entry is not found")
	}
	r = do("GET", "/exceptions?fq=lumma&fsrc=threatfox&fpage=1", nil).Body.String()
	if !strings.Contains(r, "Знайдено 50000") || !strings.Contains(r, "сторінка 2 з 500") || strings.Count(r, "Lumma (dll)") != 100 {
		t.Fatalf("search by family: wrong result / paging")
	}
}
