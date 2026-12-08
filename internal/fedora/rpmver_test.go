package fedora

import "testing"

// Cases from rpm's own test suite (tests/rpmvercmp.at).
func TestRPMVerCmp(t *testing.T) {
	cases := []struct {
		name string
		a, b string
		want int
	}{
		{"1.0 vs 1.0", "1.0", "1.0", 0},
		{"1.0 vs 2.0", "1.0", "2.0", -1},
		{"2.0 vs 1.0", "2.0", "1.0", 1},
		{"2.0.1 vs 2.0.1", "2.0.1", "2.0.1", 0},
		{"2.0 vs 2.0.1", "2.0", "2.0.1", -1},
		{"2.0.1 vs 2.0", "2.0.1", "2.0", 1},
		{"2.0.1a vs 2.0.1a", "2.0.1a", "2.0.1a", 0},
		{"2.0.1a vs 2.0.1", "2.0.1a", "2.0.1", 1},
		{"2.0.1 vs 2.0.1a", "2.0.1", "2.0.1a", -1},
		{"5.5p1 vs 5.5p1", "5.5p1", "5.5p1", 0},
		{"5.5p1 vs 5.5p2", "5.5p1", "5.5p2", -1},
		{"5.5p2 vs 5.5p1", "5.5p2", "5.5p1", 1},
		{"5.5p10 vs 5.5p10", "5.5p10", "5.5p10", 0},
		{"5.5p1 vs 5.5p10", "5.5p1", "5.5p10", -1},
		{"5.5p10 vs 5.5p1", "5.5p10", "5.5p1", 1},
		{"10xyz vs 10.1xyz", "10xyz", "10.1xyz", -1},
		{"10.1xyz vs 10xyz", "10.1xyz", "10xyz", 1},
		{"xyz10 vs xyz10", "xyz10", "xyz10", 0},
		{"xyz10 vs xyz10.1", "xyz10", "xyz10.1", -1},
		{"xyz10.1 vs xyz10", "xyz10.1", "xyz10", 1},
		{"xyz.4 vs xyz.4", "xyz.4", "xyz.4", 0},
		{"xyz.4 vs 8", "xyz.4", "8", -1},
		{"8 vs xyz.4", "8", "xyz.4", 1},
		{"xyz.4 vs 2", "xyz.4", "2", -1},
		{"2 vs xyz.4", "2", "xyz.4", 1},
		{"5.5p2 vs 5.6p1", "5.5p2", "5.6p1", -1},
		{"5.6p1 vs 5.5p2", "5.6p1", "5.5p2", 1},
		{"5.6p1 vs 6.5p1", "5.6p1", "6.5p1", -1},
		{"6.5p1 vs 5.6p1", "6.5p1", "5.6p1", 1},
		{"6.0.rc1 vs 6.0", "6.0.rc1", "6.0", 1},
		{"6.0 vs 6.0.rc1", "6.0", "6.0.rc1", -1},
		{"10b2 vs 10a1", "10b2", "10a1", 1},
		{"10a2 vs 10b2", "10a2", "10b2", -1},
		{"1.0aa vs 1.0aa", "1.0aa", "1.0aa", 0},
		{"1.0a vs 1.0aa", "1.0a", "1.0aa", -1},
		{"1.0aa vs 1.0a", "1.0aa", "1.0a", 1},
		{"10.0001 vs 10.0001", "10.0001", "10.0001", 0},
		{"10.0001 vs 10.1", "10.0001", "10.1", 0},
		{"10.1 vs 10.0001", "10.1", "10.0001", 0},
		{"10.0001 vs 10.0039", "10.0001", "10.0039", -1},
		{"10.0039 vs 10.0001", "10.0039", "10.0001", 1},
		{"4.999.9 vs 5.0", "4.999.9", "5.0", -1},
		{"5.0 vs 4.999.9", "5.0", "4.999.9", 1},
		{"20101121 vs 20101121", "20101121", "20101121", 0},
		{"20101121 vs 20101122", "20101121", "20101122", -1},
		{"20101122 vs 20101121", "20101122", "20101121", 1},
		{"2_0 vs 2_0", "2_0", "2_0", 0},
		{"2.0 vs 2_0", "2.0", "2_0", 0},
		{"2_0 vs 2.0", "2_0", "2.0", 0},
		{"a vs a", "a", "a", 0},
		{"a+ vs a+", "a+", "a+", 0},
		{"a+ vs a_", "a+", "a_", 0},
		{"a_ vs a+", "a_", "a+", 0},
		{"+a vs +a", "+a", "+a", 0},
		{"+a vs _a", "+a", "_a", 0},
		{"_a vs +a", "_a", "+a", 0},
		{"+_ vs +_", "+_", "+_", 0},
		{"_+ vs +_", "_+", "+_", 0},
		{"_+ vs _+", "_+", "_+", 0},
		{"+ vs _", "+", "_", 0},
		{"_ vs +", "_", "+", 0},
		{"1.0~rc1 vs 1.0~rc1", "1.0~rc1", "1.0~rc1", 0},
		{"1.0~rc1 vs 1.0", "1.0~rc1", "1.0", -1},
		{"1.0 vs 1.0~rc1", "1.0", "1.0~rc1", 1},
		{"1.0~rc1 vs 1.0~rc2", "1.0~rc1", "1.0~rc2", -1},
		{"1.0~rc2 vs 1.0~rc1", "1.0~rc2", "1.0~rc1", 1},
		{"1.0~rc1~git123 vs 1.0~rc1~git123", "1.0~rc1~git123", "1.0~rc1~git123", 0},
		{"1.0~rc1~git123 vs 1.0~rc1", "1.0~rc1~git123", "1.0~rc1", -1},
		{"1.0~rc1 vs 1.0~rc1~git123", "1.0~rc1", "1.0~rc1~git123", 1},
		{"1.0^ vs 1.0^", "1.0^", "1.0^", 0},
		{"1.0^ vs 1.0", "1.0^", "1.0", 1},
		{"1.0 vs 1.0^", "1.0", "1.0^", -1},
		{"1.0^git1 vs 1.0^git1", "1.0^git1", "1.0^git1", 0},
		{"1.0^git1 vs 1.0", "1.0^git1", "1.0", 1},
		{"1.0 vs 1.0^git1", "1.0", "1.0^git1", -1},
		{"1.0^git1 vs 1.0^git2", "1.0^git1", "1.0^git2", -1},
		{"1.0^git2 vs 1.0^git1", "1.0^git2", "1.0^git1", 1},
		{"1.0^git1 vs 1.01", "1.0^git1", "1.01", -1},
		{"1.01 vs 1.0^git1", "1.01", "1.0^git1", 1},
		{"1.0^20160101 vs 1.0^20160101", "1.0^20160101", "1.0^20160101", 0},
		{"1.0^20160101 vs 1.0.1", "1.0^20160101", "1.0.1", -1},
		{"1.0.1 vs 1.0^20160101", "1.0.1", "1.0^20160101", 1},
		{"1.0^20160101^git1 vs 1.0^20160101^git1", "1.0^20160101^git1", "1.0^20160101^git1", 0},
		{"1.0^20160102 vs 1.0^20160101^git1", "1.0^20160102", "1.0^20160101^git1", 1},
		{"1.0^20160101^git1 vs 1.0^20160102", "1.0^20160101^git1", "1.0^20160102", -1},
		{"1.0~rc1^git1 vs 1.0~rc1^git1", "1.0~rc1^git1", "1.0~rc1^git1", 0},
		{"1.0~rc1^git1 vs 1.0~rc1", "1.0~rc1^git1", "1.0~rc1", 1},
		{"1.0~rc1 vs 1.0~rc1^git1", "1.0~rc1", "1.0~rc1^git1", -1},
		{"1.0^git1~pre vs 1.0^git1~pre", "1.0^git1~pre", "1.0^git1~pre", 0},
		{"1.0^git1 vs 1.0^git1~pre", "1.0^git1", "1.0^git1~pre", 1},
		{"1.0^git1~pre vs 1.0^git1", "1.0^git1~pre", "1.0^git1", -1},
		{"6.fc44 vs 10.fc44", "6.fc44", "10.fc44", -1},
		{"8.18.0 vs 8.18.0", "8.18.0", "8.18.0", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := rpmvercmp(c.a, c.b); got != c.want {
				t.Errorf("rpmvercmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
			}
		})
	}
}

func TestCompareEVR(t *testing.T) {
	cases := []struct {
		name string
		a, b EVR
		want int
	}{
		{"epoch wins over version", EVR{Epoch: 1, Version: "1.0", Release: "1"}, EVR{Version: "9.0", Release: "1"}, 1},
		{"lower epoch loses", EVR{Version: "9.0", Release: "1"}, EVR{Epoch: 2, Version: "1.0", Release: "1"}, -1},
		{"version decides", EVR{Version: "8.18.0", Release: "6.fc44"}, EVR{Version: "8.18.1", Release: "1.fc44"}, -1},
		{"release decides", EVR{Version: "8.18.0", Release: "9.fc44"}, EVR{Version: "8.18.0", Release: "6.fc44"}, 1},
		{"equal", EVR{Epoch: 1, Version: "3.5.4", Release: "2.fc44"}, EVR{Epoch: 1, Version: "3.5.4", Release: "2.fc44"}, 0},
		{"tilde prerelease is older", EVR{Version: "2.0~rc1", Release: "1.fc44"}, EVR{Version: "2.0", Release: "1.fc44"}, -1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CompareEVR(c.a, c.b); got != c.want {
				t.Errorf("CompareEVR(%v, %v) = %d, want %d", c.a, c.b, got, c.want)
			}
		})
	}
}

func TestParseSourceRPM(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		wantName string
		want     EVR
		wantErr  bool
	}{
		{"simple", "curl-8.18.0-6.fc44.src.rpm", "curl", EVR{Version: "8.18.0", Release: "6.fc44"}, false},
		{"dashes in name", "python3.14-libs-compat-3.14.2-1.fc44.src.rpm", "python3.14-libs-compat", EVR{Version: "3.14.2", Release: "1.fc44"}, false},
		{"nosrc", "foo-1-2.nosrc.rpm", "foo", EVR{Version: "1", Release: "2"}, false},
		{"binary rpm", "curl-8.18.0-6.fc44.x86_64.rpm", "", EVR{}, true},
		{"no release", "curl-8.18.0.src.rpm", "", EVR{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			name, evr, err := ParseSourceRPM(c.file)
			if (err != nil) != c.wantErr {
				t.Fatalf("ParseSourceRPM(%q) error = %v, want error %v", c.file, err, c.wantErr)
			}
			if name != c.wantName || evr != c.want {
				t.Errorf("ParseSourceRPM(%q) = %q, %v; want %q, %v", c.file, name, evr, c.wantName, c.want)
			}
		})
	}
}

func TestEVRString(t *testing.T) {
	cases := []struct {
		name string
		evr  EVR
		want string
	}{
		{"no epoch", EVR{Version: "8.18.0", Release: "6.fc44"}, "8.18.0-6.fc44"},
		{"epoch", EVR{Epoch: 1, Version: "3.5.4", Release: "2.fc44"}, "1:3.5.4-2.fc44"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.evr.String(); got != c.want {
				t.Errorf("String() = %q, want %q", got, c.want)
			}
		})
	}
}
