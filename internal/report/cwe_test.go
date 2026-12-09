package report

import "testing"

// A CWE id gets vsec's short name where it has one, MITRE's name otherwise.
func TestCWEName(t *testing.T) {
	for id, want := range map[string]string{
		"CWE-119":   "Memory buffer error", // vsec's: MITRE's name is a sentence
		"CWE-843":   "Type confusion",      // MITRE's common name
		"CWE-121":   "Stack-based buffer overflow",
		"CWE-189":   "Numeric errors", // a grouping, as NVD still uses some
		"CWE-99999": "",
	} {
		if got := cweName(id); got != want {
			t.Errorf("cweName(%s) = %q, want %q", id, got, want)
		}
	}
}
