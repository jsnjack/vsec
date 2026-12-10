package cmd

import (
	"strings"
	"testing"
)

func TestEcosystemsOf(t *testing.T) {
	cases := []struct {
		names []string
		want  string
	}{
		{nil, ""},
		{[]string{"rpm", "go"}, "go,go-stdlib,rpm"},              // go includes the standard library
		{[]string{" RPM ", "rpm", "go-stdlib"}, "go-stdlib,rpm"}, // case, spaces and repeats
		{[]string{"terraform"}, "terraform"},                     // a Syft package type vsec does not rename
		{[]string{""}, ""},
	}
	for _, c := range cases {
		got, err := ecosystemsOf(c.names)
		if err != nil || strings.Join(got, ",") != c.want {
			t.Errorf("ecosystemsOf(%q) = %v, %v; want %s", c.names, got, err, c.want)
		}
	}
	_, err := ecosystemsOf([]string{"rpm", "pyhton"})
	if err == nil || !strings.Contains(err.Error(), `"pyhton"`) || !strings.Contains(err.Error(), "python") {
		t.Errorf("a misspelt ecosystem gives %v, want an error that lists the ecosystems", err)
	}
}
