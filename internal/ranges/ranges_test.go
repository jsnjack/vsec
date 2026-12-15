package ranges

import "testing"

func TestAllows(t *testing.T) {
	cases := []struct {
		ecosystem, requires, version string
		allows, known                bool
	}{
		{"python", ">=1.6.1", "4.0.0", true, true},
		{"python", "<6.0.0,>=5.2.0", "6.2.0", false, true},
		{"python", "<6.0.0,>=5.2.0", "5.9", true, true},
		{"python", "==4.0.10", "4.1.2", false, true},
		{"python", "==4.0.*", "4.0.11", true, true},
		{"python", "~=2.1", "2.9", true, true},
		{"python", "~=2.1", "3.0", false, true},
		{"python", ">=2,!=2.5", "2.5", false, true},
		{"python", "*", "1.0", true, true},
		{"python", "", "1.0", false, false},
		{"python", "@ https://example.com/a.whl", "1.0", false, false},
		{"npm", "^13.0.0", "13.0.7", true, true},
		{"npm", "^13.0.0", "14.0.6", false, true},
		{"npm", "^0.2.3", "0.3.0", false, true},
		{"npm", "~1.2.3", "1.2.9", true, true},
		{"npm", ">=1.2.0 <2.0.0", "2.0.0", false, true},
		{"npm", ">=1.2.0 <2.0.0", "1.9.0", true, true},
		{"npm", "^7.0.0 || ^8.0.0", "8.1.0", true, true},
		{"npm", "1.2 - 2.3", "2.0.0", true, true},
		{"npm", "9.x", "9.4.1", true, true},
		{"npm", "npm:glob@^9", "10.0.0", false, true},
		{"npm", "npm:@scope/glob@^9", "9.1.0", true, true},
		{"npm", "latest", "1.0.0", false, false},
		{"npm", "github:org/repo", "1.0.0", false, false},
		{"npm", "workspace:*", "1.0.0", false, false},
		{"go", "v1.2.3", "v1.3.0", false, false},
	}
	for _, c := range cases {
		if allows, known := Allows(c.ecosystem, c.requires, c.version); allows != c.allows || known != c.known {
			t.Errorf("Allows(%s, %q, %s) = %v, %v; want %v, %v", c.ecosystem, c.requires, c.version, allows, known, c.allows, c.known)
		}
	}
}
