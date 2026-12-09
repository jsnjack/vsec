package report

//go:generate go run cwe_gen.go

// cweName says what kind of flaw a CWE id is: vsec's short name for the common
// ones, otherwise the name in MITRE's list; "" for an id neither knows.
func cweName(id string) string {
	if n := cweNames[id]; n != "" {
		return n
	}
	return cweList[id]
}

// cweNames are short names of the weaknesses found most often in dependencies,
// shorter than MITRE's where its own are long: "Memory buffer error" for CWE-119.
var cweNames = map[string]string{
	"CWE-20":   "Improper input validation",
	"CWE-22":   "Path traversal",
	"CWE-77":   "Command injection",
	"CWE-78":   "OS command injection",
	"CWE-79":   "Cross-site scripting",
	"CWE-89":   "SQL injection",
	"CWE-94":   "Code injection",
	"CWE-113":  "HTTP response splitting",
	"CWE-119":  "Memory buffer error",
	"CWE-120":  "Buffer overflow",
	"CWE-122":  "Heap buffer overflow",
	"CWE-125":  "Out-of-bounds read",
	"CWE-190":  "Integer overflow",
	"CWE-200":  "Information exposure",
	"CWE-203":  "Observable discrepancy",
	"CWE-208":  "Timing discrepancy",
	"CWE-269":  "Improper privilege management",
	"CWE-276":  "Incorrect default permissions",
	"CWE-287":  "Improper authentication",
	"CWE-295":  "Improper certificate validation",
	"CWE-306":  "Missing authentication",
	"CWE-327":  "Broken or risky cryptography",
	"CWE-345":  "Insufficient verification of data authenticity",
	"CWE-347":  "Improper signature verification",
	"CWE-352":  "Cross-site request forgery",
	"CWE-362":  "Race condition",
	"CWE-369":  "Divide by zero",
	"CWE-400":  "Uncontrolled resource consumption",
	"CWE-401":  "Memory leak",
	"CWE-415":  "Double free",
	"CWE-416":  "Use after free",
	"CWE-434":  "Unrestricted file upload",
	"CWE-444":  "HTTP request smuggling",
	"CWE-476":  "NULL pointer dereference",
	"CWE-502":  "Deserialization of untrusted data",
	"CWE-601":  "Open redirect",
	"CWE-611":  "XML external entities",
	"CWE-617":  "Reachable assertion",
	"CWE-674":  "Uncontrolled recursion",
	"CWE-680":  "Integer overflow to buffer overflow",
	"CWE-704":  "Incorrect type conversion",
	"CWE-770":  "Allocation without limits",
	"CWE-772":  "Missing release of resource",
	"CWE-787":  "Out-of-bounds write",
	"CWE-834":  "Excessive iteration",
	"CWE-835":  "Infinite loop",
	"CWE-862":  "Missing authorization",
	"CWE-863":  "Incorrect authorization",
	"CWE-908":  "Use of uninitialized resource",
	"CWE-918":  "Server-side request forgery",
	"CWE-1321": "Prototype pollution",
	"CWE-1333": "Inefficient regular expression",
}
