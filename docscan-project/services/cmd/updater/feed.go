package main

// The black list from a public feed of known malware - MalwareBazaar (abuse.ch) hash exports:
//
//	docscan-updater -MergeFeed <recent.csv | full.csv.zip> -Into <blacklist.json> [-Days 365] [-Max 300000]
//	                [-Types exe,dll,...] [-Out <file>]
//
// The feed's entries ("by": "malwarebazaar") are replaced with the new ones; the organisation's own entries stay as
// they are. A hash the list already has (an own entry) is not added again. Newest first, at most -Max. The result is
// checked by the same code as the watcher's; sign it after: -SignList <file> -Kind black -Key <org-lists.key>.
// The export needs an abuse.ch Auth-Key with a confirmed email (https://bazaar.abuse.ch/export/).

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"docscan/services/pkg/orglists"
)

const feedBy = "malwarebazaar"

// file types of MalwareBazaar (file_type_guess) DocScan watches on Windows: programs, scripts, documents, archives
const feedTypes = "exe,dll,msi,scr,cpl,ocx,sys,com,js,jse,vbs,vbe,wsf,ps1,psm1,hta,bat,cmd,lnk,url,xll,jar," +
	"doc,docm,docx,dot,dotm,xls,xlsm,xlsx,xlsb,xla,xlam,ppt,pptm,pptx,rtf,pdf,one,iso,img,vhd,vhdx,zip,rar,7z,svg,html,htm"

type feedSample struct {
	sha, typ, sig string
	seen          time.Time
}

func mergeFeedCmd(args []string) int {
	fs := flag.NewFlagSet("MergeFeed", flag.ContinueOnError)
	into := fs.String("Into", "", "the black list to update (blacklist.json; a missing file = a new list)")
	out := fs.String("Out", "", "write the result here (default: the -Into file)")
	days := fs.Int("Days", 365, "only samples first seen in the last N days (0 = all)")
	max := fs.Int("Max", 300000, "at most this many feed entries (the newest)")
	types := fs.String("Types", feedTypes, "file types to take (MalwareBazaar file_type_guess), comma-separated")
	if len(args) < 2 || fs.Parse(args[2:]) != nil || *into == "" {
		fmt.Println("usage: docscan-updater -MergeFeed <recent.csv|full.csv.zip> -Into <blacklist.json> [-Days N] [-Max N] [-Types a,b] [-Out f]")
		return 2
	}
	if *out == "" {
		*out = *into
	}
	samples, err := readFeed(args[1])
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	list := &orglists.List{Schema: orglists.Schema, Description: "Чорний список організації"}
	if b, err := os.ReadFile(*into); err == nil {
		if list, err = orglists.Parse(b, "black"); err != nil {
			fmt.Printf("ERROR: %s: %v\n", *into, err)
			return 1
		}
	} else if !os.IsNotExist(err) {
		fmt.Println("ERROR:", err)
		return 1
	}

	// the organisation's own entries stay; the feed's earlier ones go
	var own []orglists.Entry
	have := map[string]bool{}
	dropped := 0
	for _, e := range list.Entries {
		if e.By == feedBy {
			dropped++
			continue
		}
		own = append(own, e)
		if e.SHA256 != "" && e.Path == "" && e.LnkTarget == "" {
			have[e.SHA256] = true
		}
	}

	want := map[string]bool{}
	for _, t := range strings.Split(strings.ToLower(*types), ",") {
		if t = strings.TrimSpace(t); t != "" {
			want[t] = true
		}
	}
	since := time.Time{}
	if *days > 0 {
		since = time.Now().AddDate(0, 0, -*days)
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i].seen.After(samples[j].seen) })
	var feed []orglists.Entry
	skipped := map[string]int{}
	for _, s := range samples {
		switch {
		case !want[s.typ]:
			skipped["type"]++
			continue
		case !since.IsZero() && s.seen.Before(since):
			skipped["age"]++
			continue
		case have[s.sha]:
			skipped["already"]++
			continue
		case len(feed) >= *max:
			skipped["max"]++
			continue
		}
		have[s.sha] = true
		sig := s.sig
		if sig == "" || sig == "n/a" {
			sig = "unknown family"
		}
		feed = append(feed, orglists.Entry{SHA256: s.sha, Comment: "MalwareBazaar: " + sig + " (" + s.typ + ")",
			Added: s.seen.Format("2006-01-02"), By: feedBy})
	}
	res := &orglists.List{Schema: orglists.Schema, Serial: list.Serial, Description: list.Description,
		Entries: append(own, feed...)}
	b, err := encodeList(res)
	if err == nil {
		_, err = orglists.Parse(b, "black") // the watcher's own check
	}
	if err == nil {
		err = os.WriteFile(*out, b, 0o644)
	}
	if err != nil {
		fmt.Println("ERROR:", err)
		return 1
	}
	fmt.Printf("%s: %d own entries kept, %d feed entries (was %d), %d MB; not taken: %v\n", *out, len(own), len(feed),
		dropped, len(b)>>20, skipped)
	fmt.Println("next: docscan-updater -SignList", *out, "-Kind black -Key <org-lists.key>")
	return 0
}

// readFeed — the samples of a MalwareBazaar CSV export (plain or zipped)
func readFeed(p string) ([]feedSample, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var r io.Reader = bytes.NewReader(raw)
	if bytes.HasPrefix(raw, []byte("PK")) {
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		var f *zip.File
		for _, x := range z.File {
			if strings.HasSuffix(strings.ToLower(x.Name), ".csv") {
				f = x
				break
			}
		}
		if f == nil {
			return nil, fmt.Errorf("%s: no .csv inside", p)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		r = rc
	}
	cr := csv.NewReader(r)
	cr.Comment = '#'        // the header lines of the export
	cr.FieldsPerRecord = -1 // tolerant to added columns
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	var out []feedSample
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %v", p, err)
		}
		// first_seen_utc, sha256_hash, md5, sha1, reporter, file_name, file_type_guess, mime_type, signature, ...
		if len(rec) < 9 {
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(rec[1]))
		if len(sha) != 64 {
			continue
		}
		seen, _ := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(rec[0]))
		out = append(out, feedSample{sha: sha, typ: strings.ToLower(strings.TrimSpace(rec[6])),
			sig: strings.TrimSpace(rec[8]), seen: seen})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no samples (not a MalwareBazaar CSV export?)", p)
	}
	return out, nil
}

// encodeList — one entry per line: a diff of two versions shows what changed
func encodeList(l *orglists.List) ([]byte, error) {
	var b bytes.Buffer
	head, err := json.Marshal(struct {
		Schema      int    `json:"schema"`
		Serial      int64  `json:"serial,omitempty"`
		Description string `json:"description,omitempty"`
	}{l.Schema, l.Serial, l.Description})
	if err != nil {
		return nil, err
	}
	b.Write(head[:len(head)-1])
	b.WriteString(`,"entries":[` + "\n")
	for i, e := range l.Entries {
		eb, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		b.Write(eb)
		if i < len(l.Entries)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("]}\n")
	return b.Bytes(), nil
}
