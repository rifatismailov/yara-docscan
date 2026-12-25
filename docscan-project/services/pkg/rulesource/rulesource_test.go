package rulesource

import "testing"

func TestMirror(t *testing.T) {
	for _, c := range []struct {
		url, repo, want string
		def             bool
	}{
		{"", "", DefaultMirror, true},
		{"", DefaultRepo, DefaultMirror, true},
		{"https://org.example/rules", "", "https://org.example/rules", false},
		{"", "org/rules", "", false},
	} {
		if got, def := Mirror(c.url, c.repo); got != c.want || def != c.def {
			t.Errorf("Mirror(%q, %q) = %q, %v; want %q, %v", c.url, c.repo, got, def, c.want, c.def)
		}
	}
}
