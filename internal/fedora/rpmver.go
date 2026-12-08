// Package fedora keeps secscan's Fedora advisory store: it syncs stable updates from
// Bodhi, attributes CVE ids to the builds they fix, and matches installed RPMs
// against them.
package fedora

import (
	"fmt"
	"strconv"
	"strings"
)

// EVR is an RPM epoch, version and release.
type EVR struct {
	Epoch   int
	Version string
	Release string
}

// String formats the EVR as [epoch:]version-release; the epoch is left out when 0.
func (e EVR) String() string {
	s := e.Version
	if e.Release != "" {
		s += "-" + e.Release
	}
	if e.Epoch > 0 {
		s = strconv.Itoa(e.Epoch) + ":" + s
	}
	return s
}

// CompareEVR compares two EVRs with RPM's rules: epoch first, then version and
// release with rpmvercmp. It returns -1, 0 or 1.
func CompareEVR(a, b EVR) int {
	switch {
	case a.Epoch < b.Epoch:
		return -1
	case a.Epoch > b.Epoch:
		return 1
	}
	if c := rpmvercmp(a.Version, b.Version); c != 0 {
		return c
	}
	return rpmvercmp(a.Release, b.Release)
}

// ParseNVR splits a name-version-release such as curl-8.18.0-6.fc44. The epoch is 0;
// NVRs carry none.
func ParseNVR(nvr string) (string, EVR, error) {
	r := strings.LastIndexByte(nvr, '-')
	if r <= 0 {
		return "", EVR{}, fmt.Errorf("parse NVR %q: no release", nvr)
	}
	v := strings.LastIndexByte(nvr[:r], '-')
	if v <= 0 {
		return "", EVR{}, fmt.Errorf("parse NVR %q: no version", nvr)
	}
	name, version, release := nvr[:v], nvr[v+1:r], nvr[r+1:]
	if version == "" || release == "" {
		return "", EVR{}, fmt.Errorf("parse NVR %q: empty version or release", nvr)
	}
	return name, EVR{Version: version, Release: release}, nil
}

// ParseSourceRPM splits a source RPM file name such as curl-8.18.0-6.fc44.src.rpm
// into its name, version and release.
func ParseSourceRPM(file string) (string, EVR, error) {
	nvr, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		nvr, ok = strings.CutSuffix(file, ".nosrc.rpm")
	}
	if !ok {
		return "", EVR{}, fmt.Errorf("parse source RPM %q: not a .src.rpm file name", file)
	}
	return ParseNVR(nvr)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// rpmvercmp is a port of rpm's rpmvercmp.c: it compares alternating numeric and
// alphabetic segments, ignores other separators, sorts "~" before everything,
// including the end of the string, and "^" after the end but before anything else.
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	at := func(s string, k int) byte {
		if k < len(s) {
			return s[k]
		}
		return 0
	}
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		ca, cb := at(a, i), at(b, j)
		if ca == '~' || cb == '~' {
			if ca != '~' {
				return 1
			}
			if cb != '~' {
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		if ca == '^' || cb == '^' {
			if ca == 0 {
				return -1
			}
			if cb == 0 {
				return 1
			}
			if ca != '^' {
				return 1
			}
			if cb != '^' {
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		if ca == 0 || cb == 0 {
			break
		}
		si, sj := i, j
		numeric := isDigit(ca)
		if numeric {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		segA, segB := a[si:i], b[sj:j]
		// Segments of different types: numeric is newer than alphabetic.
		if segB == "" {
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			segA, segB = strings.TrimLeft(segA, "0"), strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				if len(segA) > len(segB) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(segA, segB); c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	default:
		return 1
	}
}
