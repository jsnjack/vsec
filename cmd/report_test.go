package cmd

import "testing"

func TestReleaseArgs(t *testing.T) {
	cases := []struct {
		args                 []string
		wantProduct, wantRel string
		wantErr              bool
	}{
		{[]string{"shop@v1.4.2"}, "shop", "v1.4.2", false},
		{[]string{"shop", "v1.4.2"}, "shop", "v1.4.2", false},
		{[]string{"shop"}, "", "", true},
		{[]string{"alpine@sha256:abc"}, "", "", true},
	}
	for _, c := range cases {
		product, release, err := releaseArgs(c.args)
		if (err != nil) != c.wantErr || product != c.wantProduct || release != c.wantRel {
			t.Errorf("releaseArgs(%v) = %q, %q, %v", c.args, product, release, err)
		}
	}
}
