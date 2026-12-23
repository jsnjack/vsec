package fedora

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/inventory"
	"github.com/jsnjack/vsec/internal/messages"
)

func at(s string) time.Time {
	t, err := time.Parse(time.DateTime, s)
	if err != nil {
		panic(err)
	}
	return t
}

// inTestingUpdate is an update as Bodhi gives it before it is stable: no
// push or stable date, and a testing date once it entered testing.
func inTestingUpdate(alias, typ, entered string, nvrs []string, notes string, bugs ...bug) map[string]any {
	u := fakeUpdate(alias, typ, "medium", "", nvrs, notes, bugs...)
	delete(u, "date_pushed")
	delete(u, "date_stable")
	u["status"], u["autotime"], u["stable_days"], u["autokarma"], u["stable_karma"], u["karma"] = "pending", true, 7, true, 3, 1
	if entered != "" {
		u["status"], u["date_testing"] = "testing", entered
	}
	return u
}

// A sync stores the updates in testing that name a CVE, also those of other
// types than security, keeps none of them among the stable ones, and drops
// one that left testing.
func TestSourceSyncsTesting(t *testing.T) {
	fake := &fakeBodhi{releases: []map[string]any{{"name": "F44", "id_prefix": "FEDORA", "state": "current", "released_on": "2026-04-28"}}}
	fake.add(fakeUpdate("FEDORA-2026-stable", "security", "high", "2026-12-01 01:00:00", []string{"curl-8.18.0-9.fc44"}, "Fixes CVE-2026-10001"))
	fake.add(inTestingUpdate("FEDORA-2026-sec", "security", "2026-12-07 01:00:00", []string{"sudo-1.9-2.fc44"}, "", bug{"CVE-2026-10002 sudo: crash", true}))
	fake.add(inTestingUpdate("FEDORA-2026-bugfix", "bugfix", "", []string{"tar-1.35-9.fc44"}, "Fixes CVE-2026-10003"))
	fake.add(inTestingUpdate("FEDORA-2026-none", "enhancement", "2026-12-07 01:00:00", []string{"vim-9.2-1.fc44"}, "New release"))
	fake.add(inTestingUpdate("FEDORA-2026-two", "security", "2026-12-07 01:00:00", []string{"perl-A-1.0-2.fc44", "perl-B-1.0-2.fc44"}, "Fixes CVE-2026-10004"))
	src, count := newTestSource(t, fake)
	ctx := context.Background()
	res, err := src.Sync(ctx, &progressRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || !slices.Equal(res.Fields[len(res.Fields)-2:], []any{"testing", 3}) || !strings.Contains(res.Text, "3 with CVE fixes in testing") {
		t.Errorf("result %+v, want changed with 3 in testing", res)
	}
	if n := count(); n != 1 {
		t.Errorf("%d stable updates stored, want 1: those in testing are no fix yet", n)
	}
	stored := func() []string {
		t.Helper()
		rows, err := src.db.Query(`SELECT alias || ' ' || build || ' ' || cve || ' ' || tied || ' ' || stable_days || ' ' || votes || '/' || votes_needed || ' ' || entered FROM fedora_testing ORDER BY alias, build`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, strings.TrimSpace(s))
		}
		return out
	}
	want := []string{
		"FEDORA-2026-bugfix tar-1.35-9.fc44 CVE-2026-10003 1 7 1/3",
		"FEDORA-2026-sec sudo-1.9-2.fc44 CVE-2026-10002 1 7 1/3 2026-12-07T01:00:00Z",
		"FEDORA-2026-two perl-A-1.0-2.fc44 CVE-2026-10004 0 7 1/3 2026-12-07T01:00:00Z",
		"FEDORA-2026-two perl-B-1.0-2.fc44 CVE-2026-10004 0 7 1/3 2026-12-07T01:00:00Z",
	}
	if got := stored(); !slices.Equal(got, want) {
		t.Errorf("stored\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Nothing new: the data version stays, so no inventory is matched again.
	again, err := src.Sync(ctx, &progressRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed || again.Version != res.Version {
		t.Errorf("the same updates in testing: changed %v, version %q; want unchanged %q", again.Changed, again.Version, res.Version)
	}
	// One withdrawn: it is gone, and the data changed.
	fake.mu.Lock()
	fake.updates = slices.DeleteFunc(fake.updates, func(u map[string]any) bool { return u["alias"] != "FEDORA-2026-stable" })
	fake.mu.Unlock()
	gone, err := src.Sync(ctx, &progressRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	if !gone.Changed || gone.Version == res.Version || len(stored()) != 0 {
		t.Errorf("updates withdrawn: changed %v, version %q, stored %q; want changed and none", gone.Changed, gone.Version, stored())
	}
}

// The date is the package's usual one, at most the one Bodhi sets; without
// either the text says who decides.
func TestTestingOutlook(t *testing.T) {
	now := at("2026-12-16 14:00:00")
	f := testingFix{Alias: "FEDORA-2026-1", NVR: "sudo-1.9-2.fc44", Tied: true, Entered: at("2026-12-15 01:30:00"), StableDays: 7, Votes: 1, VotesNeeded: 3}
	with := func(change func(*testingFix)) testingFix {
		c := f
		change(&c)
		return c
	}
	day := 24 * time.Hour
	head := "Fix in testing: sudo-1.9-2.fc44 since 2026-12-15 (FEDORA-2026-1, 1 of 3 votes). "
	cases := []struct {
		name     string
		fix      testingFix
		pace     pace
		expected string
		text     string
	}{
		{"usual pace", f, pace{10, 4 * day}, "2026-12-19",
			head + "Expected in stable about 2026-12-19, and by 2026-12-23 at the latest, unless testers vote against it. Updates of sudo usually spend 4 days in testing (median of the last 10)."},
		{"usual pace slower than Bodhi's days", f, pace{10, 12 * day}, "2026-12-23", head + "Expected in stable by 2026-12-23, unless testers vote against it."},
		{"usual pace already passed", with(func(f *testingFix) { f.Entered = at("2026-12-11 01:30:00") }), pace{10, day}, "2026-12-19",
			"Fix in testing: sudo-1.9-2.fc44 since 2026-12-11 (FEDORA-2026-1, 1 of 3 votes). Expected in stable by 2026-12-19, unless testers vote against it."},
		{"too few updates for a pace", f, pace{2, day}, "2026-12-23", head + "Expected in stable by 2026-12-23, unless testers vote against it."},
		{"queued for stable", with(func(f *testingFix) { f.Queued = true }), pace{10, 4 * day}, "2026-12-17",
			"Fix in testing: sudo-1.9-2.fc44 since 2026-12-15 (FEDORA-2026-1). It is queued for stable: expected 2026-12-17, with Fedora's next daily push."},
		{"not in testing yet", with(func(f *testingFix) { f.Entered = time.Time{} }), pace{}, "2026-12-25",
			"Fix in testing: sudo-1.9-2.fc44, submitted and entering testing with Fedora's next daily push (FEDORA-2026-1, 1 of 3 votes). Expected in stable by 2026-12-25, unless testers vote against it."},
		{"never pushed by itself", with(func(f *testingFix) { f.StableDays, f.VotesNeeded = 0, 0 }), pace{}, "",
			"Fix in testing: sudo-1.9-2.fc44 since 2026-12-15 (FEDORA-2026-1). Its maintainer decides when it moves to stable."},
		{"named for the whole update", with(func(f *testingFix) { f.Tied = false }), pace{}, "2026-12-23",
			"Possible fix in testing, in an update of several packages: sudo-1.9-2.fc44 since 2026-12-15 (FEDORA-2026-1, 1 of 3 votes). Expected in stable by 2026-12-23, unless testers vote against it."},
	}
	var texts []string
	for _, c := range cases {
		text, expected := testingOutlook("sudo", c.fix, c.pace, now)
		texts = append(texts, text)
		got := ""
		if !expected.IsZero() {
			got = expected.Format(time.DateOnly)
		}
		if text != c.text || got != c.expected {
			t.Errorf("%s: %q on %q\nwant %q on %q", c.name, text, got, c.text, c.expected)
		}
	}
	texts = append(texts, waitOutlook("curl", 44, pace{10, 46 * day}))
	messages.Golden(t, "Fedora: when the fix comes", texts)
}

func TestWaitOutlook(t *testing.T) {
	const none = "No fix is in testing yet."
	if got := waitOutlook("curl", 44, pace{minUpdates - 1, time.Hour}); got != none {
		t.Errorf("too few updates: %q", got)
	}
	want := none + " Fedora 44 usually fixes curl CVEs 46 days after NVD publishes them (median of the last 10 updates)."
	if got := waitOutlook("curl", 44, pace{10, 46*24*time.Hour + 5*time.Hour}); got != want {
		t.Errorf("%q\nwant %q", got, want)
	}
}

// A fix in testing makes a CVE open, whatever NVD says, with the build and
// the date to expect it. An update of several packages that names the CVE for
// none of them does so for each, as once it is stable, unless NVD's range
// leaves the version out. An installed build that has the fix is not affected;
// any other CVE without a fix says how long the release usually takes.
func TestUnfixedInTesting(t *testing.T) {
	ctx := context.Background()
	st := testStore(t)
	db := st.DataDB()
	stable := []bodhiUpdate{storedUpdate("FEDORA-46-1", "security", "high", "2026-11-02 01:00:00", "",
		[]bodhiBuild{rpmBuild("openssl-4.0.4-1.fc46", 1)}, secBug("CVE-2026-10001 openssl: fixed upstream"))}
	var past []bodhiUpdate
	published := map[string]time.Time{}
	for i := range 4 {
		id := fmt.Sprintf("CVE-2026-2000%d", i)
		u := storedUpdate(fmt.Sprintf("FEDORA-44-%d", i), "security", "high", fmt.Sprintf("2026-0%d-21 01:00:00", i+3), "",
			[]bodhiBuild{rpmBuild(fmt.Sprintf("openssl-3.5.%d-1.fc44", i), 1)}, secBug(id+" openssl: past"))
		past = append(past, u)
		published[id] = at(fmt.Sprintf("2026-0%d-01 01:00:00", i+3))
	}
	for release, us := range map[int][]bodhiUpdate{44: past, 46: stable} {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := storeUpdates(ctx, tx, release, us); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	entered := "2026-12-15 01:30:00"
	testing := func(alias, nvr, notes string, more ...string) bodhiUpdate {
		u := storedUpdate(alias, "security", "low", "", notes, []bodhiBuild{rpmBuild(nvr, 1)})
		for _, m := range more {
			u.Builds = append(u.Builds, rpmBuild(m, 0))
		}
		u.Status, u.DatePushed, u.DateTesting, u.Autotime, u.StableDays = "testing", nil, &entered, true, 7
		return u
	}
	src := NewSource(db, nil, 44).(*Source)
	src.now = func() time.Time { return at("2026-12-16 14:00:00") }
	if _, err := src.storeTesting(ctx, []bodhiUpdate{
		testing("FEDORA-44-new", "openssl-3.5.9-2.fc44", "Fixes CVE-2026-10002 and CVE-2026-10003"),
		testing("FEDORA-44-had", "openssl-3.5.9-1.fc44", "Fixes CVE-2026-10004"),
		testing("FEDORA-44-many", "openssl-3.5.9-3.fc44", "Fixes CVE-2026-10005 and CVE-2026-10006", "openssl-mod-a-1.0-2.fc44"),
		testing("FEDORA-44-hadmany", "openssl-3.5.8-1.fc44", "Fixes CVE-2026-10007", "openssl-mod-a-1.0-1.fc44"),
	}); err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{published: published, cpes: map[string][]findings.Record{
		"CVE-2026-10001": {nvd("CVE-2026-10001", "openssl openssl", "< 3.5.10", "3.5.10")},
		// Out of NVD's range, but Fedora fixes it in a newer build.
		"CVE-2026-10002": {nvd("CVE-2026-10002", "openssl openssl", "< 3.5.5", "3.5.5")},
		"CVE-2026-10006": {nvd("CVE-2026-10006", "openssl openssl", "< 3.5.5", "3.5.5")},
	}}
	one := 1
	m := NewMatcher(st)
	m.now = src.now
	got, err := m.Unfixed(ctx, 44, []inventory.Package{pkg("openssl-libs", "3.5.9-1.fc44", "openssl-3.5.9-1.fc44.src.rpm", &one)}, "web", nil, up)
	if err != nil {
		t.Fatal(err)
	}
	verdicts := map[string]string{}
	for _, r := range got.Records {
		v := "not affected"
		if r.Affected {
			v = "affected"
		} else if r.Undecided {
			v = "undecided"
		}
		verdicts[r.ID] = v + " | " + r.FixInTesting
	}
	want := map[string]string{
		"CVE-2026-10001": "affected | ",
		"CVE-2026-10002": "affected | openssl-3.5.9-2.fc44",
		"CVE-2026-10003": "affected | openssl-3.5.9-2.fc44",
		"CVE-2026-10004": "not affected | ",
		"CVE-2026-10005": "affected | openssl-3.5.9-3.fc44",
		"CVE-2026-10006": "not affected | ",
		"CVE-2026-10007": "not affected | ",
	}
	if !reflect.DeepEqual(verdicts, want) {
		t.Errorf("records %v\nwant %v", verdicts, want)
	}
	for _, f := range got.Findings {
		if f.FixState != findings.FixNone || !f.Open() {
			t.Errorf("%s: state %v, open %v; want open with no fix", f.ID, f.FixState, f.Open())
		}
		switch f.ID {
		case "CVE-2026-10001":
			if !f.FixExpected.IsZero() || !strings.HasSuffix(f.FixOutlook, "Fedora 44 usually fixes openssl CVEs 20 days after NVD publishes them (median of the last 4 updates).") {
				t.Errorf("%s: expected %v, %q", f.ID, f.FixExpected, f.FixOutlook)
			}
		case "CVE-2026-10005":
			if f.FixExpected.Format(time.DateOnly) != "2026-12-23" || !strings.HasPrefix(f.FixOutlook, "Possible fix in testing, in an update of several packages: openssl-3.5.9-3.fc44") ||
				!strings.HasPrefix(f.NoDistroFix, "FEDORA-44-many, in testing, fixes it in openssl-3.5.9-3.fc44") {
				t.Errorf("%s: expected %v, %q, %q", f.ID, f.FixExpected, f.FixOutlook, f.NoDistroFix)
			}
		default:
			if f.FixExpected.Format(time.DateOnly) != "2026-12-23" || f.Severity != findings.Low || f.SeverityFrom != "Fedora" ||
				!strings.HasPrefix(f.NoDistroFix, "FEDORA-44-new, in testing, fixes it in openssl-3.5.9-2.fc44") {
				t.Errorf("%s: expected %v, %v from %q, %q", f.ID, f.FixExpected, f.Severity, f.SeverityFrom, f.NoDistroFix)
			}
		}
	}

	messages.Golden(t, "Fedora vulnerabilities with a fix in testing", notesOf(got.Records))

	// explain finds the update by its CVEs and lists it as no fix yet.
	rs, err := m.Fixes(ctx, []string{"CVE-2026-10002"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Source != "Fedora 44 testing" || rs[0].FixState != findings.FixNone || rs[0].FixedIn != "" {
		t.Errorf("records of CVE-2026-10002: %+v", rs)
	}
	if ids, known, err := m.UpdateCVEs(ctx, "FEDORA-44-new"); err != nil || !known || !slices.Equal(ids, []string{"CVE-2026-10002", "CVE-2026-10003"}) {
		t.Errorf("CVEs of an update in testing: %q, known %v, %v", ids, known, err)
	}
}
