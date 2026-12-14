package cmd

import "testing"

func TestReportFileName(t *testing.T) {
	cases := map[string]string{
		"shop-v1.4.2":     "shop-v1.4.2.html",
		"fedora:44":       "fedora-44.html",
		"../../etc/x y":   "etc-x-y.html",
		"~":               "report.html",
		"app v1.2 (beta)": "app-v1.2-beta.html",
	}
	for in, want := range cases {
		if got := reportFileName(in); got != want {
			t.Errorf("reportFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckFormat(t *testing.T) {
	for _, f := range []string{"", "html", "tsv"} {
		if err := checkFormat(f); err != nil {
			t.Errorf("checkFormat(%q) = %v", f, err)
		}
	}
	if err := checkFormat("json"); err == nil {
		t.Error("checkFormat accepted json")
	}
}
