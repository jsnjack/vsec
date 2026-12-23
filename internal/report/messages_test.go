package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jsnjack/vsec/internal/findings"
	"github.com/jsnjack/vsec/internal/messages"
)

// pageStub stands in for the page's DOM: el gives the text a reader sees, a
// paragraph per line.
const pageStub = `
const block = new Set(["p", "h3", "div"]);
const el = (tag, props, ...kids) => {
  const text = ((props && props.text) || "") + kids.flat(9).filter((k) => k !== null && k !== undefined && k !== false).join("");
  return block.has(tag) ? text.replace(/\n?$/, "\n") : text;
};
const extLink = (url, text) => text, link = (id) => id, pill = (s) => SEV_LABEL[s], command = (c) => "  $ " + c + "\n";
const linesOf = (kids) => kids.flat(9).filter(Boolean).flatMap((k) => k.split("\n")).filter(Boolean);
`

// What the page answers to a search for a vulnerability no row shows, and
// how it says to fix one, as a reader sees them.
func TestPageMessages(t *testing.T) {
	undecided := findings.Record{Finding: curl("web"), Source: "Fedora 44 updates", Undecided: true,
		Note: "NVD does not list the affected versions yet. No Fedora 44 update fixes it yet. Fedora bug 2598151 is open."}
	undecided.ID, undecided.FixOutlook = "CVE-2026-1", "No fix is in testing yet."
	aside, fixed := grypeFedoraRecord("web", true), fedoraRecord("api", false)
	aside.ID, fixed.ID = "CVE-2026-2", "CVE-2026-3"
	excluded := curl("web")
	excluded.ID = "CVE-2026-2"
	p := Page{
		Kinds:    map[string]string{"api": "image", "web": "image"},
		Data:     time.Date(2026, 12, 14, 11, 19, 0, 0, time.UTC),
		Records:  []findings.Record{undecided, aside, fixed},
		SetAside: []findings.SetAside{{Finding: excluded, Reason: findings.AsideGrypeFedora}},
	}
	l := lookupOf(p, nil, "images")
	err := l.describe(func(fs []findings.Finding) error {
		for i := range fs {
			fs[i].Severity, fs[i].SeverityFrom = findings.High, "NVD"
			fs[i].Details = findings.Details{Description: "A flaw.", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", CVSSScore: 7.5, CVSSSource: "NVD"}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	const rows = `[
  {state: "open", status: "no Fedora fix yet", severity: "high", no_distro_fix: "Fedora 46 fixed it in curl-8.20.2-1.fc46; Fedora bug 2598151 is open", fix_outlook: "No fix is in testing yet."},
  {state: "open", status: "no Fedora fix yet", severity: "low", in_testing: "curl-8.18.0-18.fc44", no_distro_fix: "FEDORA-2026-1, in testing, fixes it in curl-8.18.0-18.fc44; Fedora bug 2598151 is open", fix_outlook: "Fix in testing: curl-8.18.0-18.fc44 since 2026-12-16 (FEDORA-2026-1). Its maintainer decides when it moves to stable."},
  {state: "open", status: "won't fix", severity: "high", package: "unzip"},
  {state: "open", status: "no fix yet", severity: "low", package: "tar"},
  {state: "open", status: "fix not released yet", severity: "low"},
  {state: "not-shipped", status: ""},
]`
	var got []string
	runNode(t, `const D = {unit: "images", targets: ["registry.example.com/shop/*:v1.4.2"], generated: "2026-12-14"}, DIFF = null, urgent = (r) => r.severity === "high";`+
		pageStub+pageScript(t, "SEV_LABEL", "fmt", "plural", "SITES", "siteOf", "linked", "CVSS_FROM", "cvssFrom", "impactText", "SHELL_WORD", "shellWord", "explainCommands",
		"LOOKUP_VERDICTS", "MAX_PLACES", "placeList", "aboutVuln", "thirdPartyNote", "lookupAnswer", "fixCommand", "fixAdvice")+
		"const l = "+string(lookup)+", out = [];"+
		`for (const id of ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"]) out.push("--- search for " + id, ...linesOf(lookupAnswer(id, l)), "");`+
		"for (const r of "+rows+`) out.push("--- how to fix: " + (r.status || r.state), ...linesOf(fixAdvice(r)), "");`+
		"console.log(JSON.stringify(out));", &got)
	messages.Golden(t, "The HTML page's answers", got)
}
