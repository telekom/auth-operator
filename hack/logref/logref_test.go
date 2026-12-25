// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

// Package logref keeps docs/logging-reference.md in sync with the logger call
// sites. The generated message catalog is rewritten with
//
//	go test ./hack/logref -update
//
// and every other run fails when the catalog, the component map or the
// hand-written field tables drift from the code.
package logref

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated catalog in docs/logging-reference.md")

const (
	root      = "../.."
	docPath   = root + "/docs/logging-reference.md"
	beginMark = "<!-- BEGIN GENERATED LOG CATALOG: go test ./hack/logref -update -->"
	endMark   = "<!-- END GENERATED LOG CATALOG -->"
)

// sourceDirs hold the code of every binary that takes the logging flags.
var sourceDirs = []string{"api", "cmd", "internal", "pkg", "hack"}

// components maps a source path prefix to the documented component and the
// binary or auth-operator command it runs in. Every file with a log call must match.
var components = []struct{ prefix, name, process string }{
	{"cmd/root.go", "Startup", "controller, webhook"},
	{"cmd/controller.go", "Controller manager setup", "controller"},
	{"cmd/webhook.go", "Webhook server setup", "webhook"},
	{"internal/controller/", "Reconcilers", "controller"},
	{"internal/webhook/authorization/webhook_authorizer.go", "Authorization webhook (/authorize)", "webhook"},
	{"internal/webhook/authorization/binddefinition_bridge.go", "Authorization webhook (/authorize)", "webhook"},
	{"internal/webhook/authorization/emergency_authorization.go", "Authorization webhook (/authorize)", "webhook"},
	{"internal/webhook/authorization/v1alpha1/", "CRD validation webhooks", "webhook"},
	{"internal/webhook/authorization/", "Namespace admission webhooks", "webhook"},
	{"pkg/discovery/", "API discovery", "controller"},
	{"pkg/capabilities/", "Capability detection", "controller"},
	{"hack/verify-rendered-rbac.go", "Rendered RBAC verification", "verify-rendered-rbac"},
	{"hack/benchmark/", "Creator-tracking benchmark", "creator-tracking-benchmark"},
}

// loggerBase matches the receivers that hold a logr.Logger.
var loggerBase = regexp.MustCompile(`^(logger|log|setupLog|wa\.Log|w\.log|log\.FromContext\(ctx\))$`)

type entry struct {
	file, level, msg string
	keys             []string
	deferred         bool // logged from a deferred function, so on every return path
}

func componentOf(file string) (name, process string, ok bool) {
	for _, c := range components {
		if strings.HasPrefix(file, c.prefix) {
			return c.name, c.process, true
		}
	}
	return "", "", false
}

func render(fset *token.FileSet, n ast.Node) string {
	var b bytes.Buffer
	_ = printer.Fprint(&b, fset, n)
	return b.String()
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// message renders the msg argument: a literal, the format of fmt.Sprintf, or
// <name> for a variable.
func message(fset *token.FileSet, e ast.Expr) (string, bool) {
	if s, ok := stringLit(e); ok {
		return s, true
	}
	if call, ok := e.(*ast.CallExpr); ok && render(fset, call.Fun) == "fmt.Sprintf" && len(call.Args) > 0 {
		return stringLit(call.Args[0])
	}
	if id, ok := e.(*ast.Ident); ok {
		return "<" + id.Name + ">", true
	}
	if bin, ok := e.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		x, okX := message(fset, bin.X)
		y, okY := message(fset, bin.Y)
		return x + y, okX && okY
	}
	return "", false
}

type collector struct {
	deferred   []*ast.DeferStmt // in the file being collected
	fset       *token.FileSet
	entries    []entry
	withValues map[string][]string
	problems   []string
}

// collect parses the sources and returns every logr Info and Error call, or
// fails with the call sites that cannot be documented.
func collect(t *testing.T) ([]entry, map[string][]string) {
	t.Helper()
	c := &collector{fset: token.NewFileSet(), withValues: map[string][]string{}}
	for _, dir := range sourceDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			return c.file(path)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(c.problems) > 0 {
		t.Fatalf("log call sites cannot be documented:\n%s", strings.Join(c.problems, "\n"))
	}
	return c.entries, c.withValues
}

// file inspects every function body in path. Each top-level function, or
// function literal in a declaration such as a cobra hook, is the scope for
// spread key/value slices.
func (c *collector) file(path string) error {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	file, err := parser.ParseFile(c.fset, path, nil, 0)
	if err != nil {
		return err
	}
	var bodies []*ast.BlockStmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			if fn.Body != nil {
				bodies = append(bodies, fn.Body)
			}
			continue
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				bodies = append(bodies, lit.Body)
				return false
			}
			return true
		})
	}
	c.deferred = nil
	ast.Inspect(file, func(n ast.Node) bool {
		if d, ok := n.(*ast.DeferStmt); ok {
			c.deferred = append(c.deferred, d)
		}
		return true
	})
	for _, body := range bodies {
		ast.Inspect(body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				c.call(rel, body, call)
			}
			return true
		})
	}
	return nil
}

func (c *collector) problem(call *ast.CallExpr, rel, msg string) {
	c.problems = append(c.problems, fmt.Sprintf("%s:%d: %s", rel, c.fset.Position(call.Pos()).Line, msg))
}

// call records call if it is a logger Info, Error or WithValues call.
func (c *collector) call(rel string, body *ast.BlockStmt, call *ast.CallExpr) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	if sel.Sel.Name == "WithValues" && loggerBase.MatchString(render(c.fset, sel.X)) {
		for i := 0; i < len(call.Args); i += 2 {
			if k, ok := stringLit(call.Args[i]); ok {
				c.withValues[rel] = append(c.withValues[rel], k)
			}
		}
		return
	}
	if sel.Sel.Name != "Info" && sel.Sel.Name != "Error" {
		return
	}
	base, level, ok := c.level(rel, call, sel)
	if !ok {
		return
	}
	args := call.Args
	if sel.Sel.Name == "Error" {
		if len(args) < 2 {
			return // err.Error()
		}
		level, args = "error", args[1:]
	}
	if len(args) == 0 {
		return
	}
	if !loggerBase.MatchString(render(c.fset, base)) {
		if _, isLit := stringLit(args[0]); isLit && render(c.fset, base) != "http" {
			c.problem(call, rel, "log-shaped call on unknown receiver "+render(c.fset, base))
		}
		return
	}
	msg, ok := message(c.fset, args[0])
	if !ok {
		c.problem(call, rel, "message is not a literal, fmt.Sprintf format or variable")
		return
	}
	if _, _, ok := componentOf(rel); !ok {
		c.problem(call, rel, "file has no entry in the components map")
	}
	deferred := slices.ContainsFunc(c.deferred, func(d *ast.DeferStmt) bool { return d.Pos() <= call.Pos() && call.End() <= d.End() })
	c.entries = append(c.entries, entry{file: rel, level: level, msg: msg, keys: c.keys(rel, body, call, args[1:]), deferred: deferred})
}

// level splits a V(n) receiver into its base logger and level.
func (c *collector) level(rel string, call *ast.CallExpr, sel *ast.SelectorExpr) (ast.Expr, string, bool) {
	v, ok := sel.X.(*ast.CallExpr)
	if !ok {
		return sel.X, "V(0)", true
	}
	vs, ok := v.Fun.(*ast.SelectorExpr)
	if !ok || vs.Sel.Name != "V" || len(v.Args) != 1 {
		return sel.X, "V(0)", true
	}
	lit, ok := v.Args[0].(*ast.BasicLit)
	if !ok {
		c.problem(call, rel, "V() level is not a literal")
		return nil, "", false
	}
	return vs.X, "V(" + lit.Value + ")", true
}

// keys returns the literal keys of the key/value arguments kv, expanding a
// trailing spread slice from its assignments in body.
func (c *collector) keys(rel string, body *ast.BlockStmt, call *ast.CallExpr, kv []ast.Expr) []string {
	var keys []string
	for i := 0; i < len(kv); i += 2 {
		if call.Ellipsis.IsValid() && i == len(kv)-1 {
			id, ok := kv[i].(*ast.Ident)
			if !ok {
				c.problem(call, rel, "spread key/value argument is not a local variable")
				continue
			}
			keys = append(keys, sliceKeys(body, id.Name)...)
			continue
		}
		k, ok := stringLit(kv[i])
		if !ok {
			c.problem(call, rel, "key is not a string literal")
			continue
		}
		keys = append(keys, k)
	}
	return keys
}

// sliceKeys returns the literal keys assigned to the []any key/value slice
// name in body, from its composite literal and append calls.
func sliceKeys(body *ast.BlockStmt, name string) []string {
	var keys []string
	add := func(elts []ast.Expr) {
		for i := 0; i < len(elts); i += 2 {
			if k, ok := stringLit(elts[i]); ok && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if id, ok := as.Lhs[0].(*ast.Ident); !ok || id.Name != name {
			return true
		}
		switch rhs := as.Rhs[0].(type) {
		case *ast.CompositeLit:
			add(rhs.Elts)
		case *ast.CallExpr:
			if fn, ok := rhs.Fun.(*ast.Ident); ok && fn.Name == "append" && len(rhs.Args) > 1 {
				add(rhs.Args[1:])
			}
		}
		return true
	})
	return keys
}

var levelOrder = map[string]int{"error": 0, "V(0)": 1, "V(1)": 2, "V(2)": 3, "V(3)": 4, "V(4)": 5}

func catalog(entries []entry, withValues map[string][]string) string {
	byFile := map[string][]string{}
	for _, e := range entries {
		keys := "—"
		if len(e.keys) > 0 {
			keys = "`" + strings.Join(e.keys, "`, `") + "`"
		}
		msg := strings.ReplaceAll(e.msg, "|", `\|`)
		row := fmt.Sprintf("%d\x00| %s | `%s` | %s |", levelOrder[e.level], e.level, msg, keys)
		if !slices.Contains(byFile[e.file], row) {
			byFile[e.file] = append(byFile[e.file], row)
		}
	}
	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	// Group by component in map order, then by file.
	rank := func(f string) int {
		for i, c := range components {
			if strings.HasPrefix(f, c.prefix) {
				return i
			}
		}
		return len(components)
	}
	slices.SortFunc(files, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})

	var b strings.Builder
	b.WriteString(beginMark + "\n")
	current := ""
	for _, f := range files {
		name, process, _ := componentOf(f)
		if name != current {
			fmt.Fprintf(&b, "\n### %s\n\nRuns in: `%s`.\n", name, process)
			current = name
		}
		fmt.Fprintf(&b, "\n#### `%s`\n\n", f)
		if keys := withValues[f]; len(keys) > 0 {
			slices.Sort(keys)
			fmt.Fprintf(&b, "Context keys added with `WithValues`: `%s`.\n\n", strings.Join(slices.Compact(keys), "`, `"))
		}
		b.WriteString("| Level | Message | Keys |\n|-------|---------|------|\n")
		rows := byFile[f]
		slices.Sort(rows)
		for _, r := range rows {
			b.WriteString(r[strings.IndexByte(r, 0)+1:] + "\n")
		}
	}
	b.WriteString("\n" + endMark)
	return b.String()
}

// notPersonalKeys lists every logged key that holds no personal data: counts,
// flags, configuration, kinds, platform resource names and RBAC object names
// the platform defines. A logged key must be here or in the table under
// "## Fields that can hold personal data", so a new key fails the test until
// it is classified.
var notPersonalKeys = strings.Fields(`
	activeNamespaceCount allowProtectedLabelChanges allowed apiGroup apiGroupCount authorizer bdIndex
	bindDefinition bindDefinitionConcurrency bindDefinitionCount bindDefinitionName
	bindDefinitionNamespaceSelectorLabelGroups bindingKind blockingResourceCount burst bypassReason
	cacheAge cacheSyncTimeout capiOperatorUpdateBypass certsDir clusterRoleBindingName clusterRoleName
	clusterRoleRef clusterRoleRefCount clusterRoleRefs commit concurrency conflictsWith count crbCount
	crd currentUID decision deletionTimestamp disableCertRotation duration emergencyNamespaceCrossTenant
	emergencyNamespaceTenant enableHTTP2 enableLeaderElection endpoint evaluatedCount existingOwnerKind
	existingOwnerUID expectedCount externalCount externalSAs extraKey failedCount fieldManagers generatedCount generatedSACount
	generatedSAs generation got gracefulShutdownTimeout group groupCount groupVersion gvk gvr
	health-probe-bind-address includeRestricted index isAggregating isDeleting isServiceAccount itemCount kind label
	labelCount latency legacyOwner logFormat matchedField matchedRule matchingNamespaces method
	metrics-bind-address missingCount missingRoleRefCount missingRoles mode namespaceCount
	namespaceStatusConcurrency newOwner
	nodeKey observedGeneration oldOwner operation outdatedCount ownerError ownerUID phase policy policyRef port
	rateLimit rbCount rbIndex rbacPolicy rbacPolicyConcurrency removedLabel requestCount requeueAfter
	requiredGVKs resource resourceType resourceVersion resourcesChecked resourcesSkipped
	restrictedBindDefinitionConcurrency restrictedBindDefinitions restrictedRoleDefinitionConcurrency
	restrictedRoleDefinitions result roleBindingCount roleBindingIndex roleBindingSpecCount roleBindings
	roleDefinition roleDefinitionConcurrency roleDefinitionCount roleDefinitionName ruleCount rulesCount
	samplingRate selectedPolicy selector selectorCount selectorIndex serverVersion skipUpdateLabelChecks
	skippedCount stalled status strictSANamespaceOwnership subjectCount subjects targetConfigMap targetRole
	tdgMigration timeout totalBindDefinitions totalBound totalNamespaces trackerResyncInterval
	trackerSyncInterval usage userKey verb verbosity version violationCount webhook webhookAuthorizer
	webhookAuthorizerConcurrency
`)

// assertSameKeys fails unless the documented keys equal the code keys.
func assertSameKeys(t *testing.T, heading string, documented []string, code map[string]bool) {
	t.Helper()
	for _, k := range documented {
		if !code[k] {
			t.Errorf("%q is documented under %q but not logged", k, heading)
		}
	}
	for k := range code {
		if !slices.Contains(documented, k) {
			t.Errorf("%q is logged but missing under %q", k, heading)
		}
	}
}

// tableKeys returns the backticked names in the first column of the markdown
// table that follows heading.
func tableKeys(t *testing.T, doc, heading string) []string {
	t.Helper()
	i := strings.Index(doc, heading)
	if i < 0 {
		t.Fatalf("%s: heading %q not found", docPath, heading)
	}
	var keys []string
	inTable := false
	for _, line := range strings.Split(doc[i+len(heading):], "\n") {
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		first := strings.Split(line, "|")[1]
		for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(first, -1) {
			keys = append(keys, m[1])
		}
	}
	if len(keys) == 0 {
		t.Fatalf("%s: no keys in the table under %q", docPath, heading)
	}
	return keys
}

func TestLoggingReference(t *testing.T) {
	entries, withValues := collect(t)
	data, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	if !checkCatalog(t, doc, catalog(entries, withValues)) {
		return
	}

	codeKeys := map[string]bool{}
	for _, e := range entries {
		for _, k := range e.keys {
			codeKeys[k] = true
		}
	}
	for _, keys := range withValues {
		for _, k := range keys {
			codeKeys[k] = true
		}
	}
	checkLevels(t, doc, entries)
	checkDecisions(t, doc, entries)
	checkPersonalData(t, doc, codeKeys)
	checkPersonalDataColumns(t, doc, entries, withValues)

	// Nothing that names a credential is logged.
	secret := regexp.MustCompile(`(?i)token|password|passphrase|secret|credential|bearer|private`)
	for k := range codeKeys {
		if secret.MatchString(k) {
			t.Errorf("log key %q names a credential; see \"## Never logged\"", k)
		}
	}
}

// checkCatalog compares the generated catalog with the doc, or rewrites it
// with -update. It reports whether the remaining checks should run.
func checkCatalog(t *testing.T, doc, want string) bool {
	t.Helper()
	begin, end := strings.Index(doc, beginMark), strings.Index(doc, endMark)
	if begin < 0 || end < begin {
		t.Fatalf("%s: generated catalog markers missing", docPath)
	}
	if doc[begin:end+len(endMark)] == want {
		return true
	}
	if !*update {
		t.Fatalf("%s is out of date with the logger call sites; run: go test ./hack/logref -update", docPath)
	}
	if err := os.WriteFile(docPath, []byte(doc[:begin]+want+doc[end+len(endMark):]), 0o600); err != nil {
		t.Fatal(err)
	}
	return false
}

// checkLevels requires every level used in code in the level table.
func checkLevels(t *testing.T, doc string, entries []entry) {
	t.Helper()
	documented := tableKeys(t, doc, "## Levels")
	for _, e := range entries {
		if !slices.Contains(documented, e.level) {
			t.Errorf("level %s is used in code but not described under \"## Levels\"", e.level)
		}
	}
}

// checkDecisions compares the decision field table exactly with the keys of
// the decision log, and requires every /authorize rejection before
// evaluation in the decision section.
func checkDecisions(t *testing.T, doc string, entries []entry) {
	t.Helper()
	decisionKeys := map[string]bool{}
	for _, e := range entries {
		if e.msg == "authorization decision" {
			for _, k := range e.keys {
				decisionKeys[k] = true
			}
		}
	}
	assertSameKeys(t, "### Authorization decision fields", tableKeys(t, doc, "### Authorization decision fields"), decisionKeys)

	// Every line the /authorize handler logs, at any level, is described next
	// to the decision log; rejections before evaluation are table rows.
	section := doc[strings.Index(doc, "## Authorization decisions"):strings.Index(doc, "### Authorization decision fields")]
	prose := strings.Join(strings.Fields(section), " ")
	checkRejectionRows(t, section, entries)
	for _, e := range entries {
		if e.file != "internal/webhook/authorization/webhook_authorizer.go" || strings.HasPrefix(e.msg, "<") {
			continue
		}
		rejection := strings.HasPrefix(e.msg, "rejecting") || strings.Contains(e.msg, "rejecting request") ||
			strings.Contains(e.msg, "failed to decode") || strings.Contains(e.msg, "bearer token")
		switch {
		case e.deferred && e.level != "error" && (!strings.Contains(prose, "access line `"+e.msg+"`") || !strings.Contains(prose, "every request")):
			t.Errorf("deferred /authorize line %s %q must be described as written for every request", e.level, e.msg)
		case rejection && !strings.Contains(section, "| `"+e.level+"` | `"+e.msg+"` |"):
			t.Errorf("rejection %s %q is not a row of the table under \"## Authorization decisions\"", e.level, e.msg)
		case !strings.Contains(prose, "`"+e.msg+"`"):
			t.Errorf("/authorize line %s %q is not described under \"## Authorization decisions\"", e.level, e.msg)
		}
	}
}

// checkRejectionRows reports rejectionRowProblems as test errors.
func checkRejectionRows(t *testing.T, section string, entries []entry) {
	t.Helper()
	for _, p := range rejectionRowProblems(section, entries) {
		t.Error(p)
	}
}

// rejectionRowProblems requires every row of the pre-evaluation table to name,
// in its message cell, a message the /authorize handler logs at the level in
// its level cell. A deferred access line is written even for responses
// without a line of their own, so "no log line" is wrong.
func rejectionRowProblems(section string, entries []entry) []string {
	var problems []string
	if strings.Contains(section, "no log line") {
		problems = append(problems, `"## Authorization decisions" says "no log line", but the deferred access line is written for every request`)
	}
	for _, row := range strings.Split(section, "\n") {
		cells := strings.Split(row, "|")
		if !strings.HasPrefix(row, "| ") || len(cells) < 4 || strings.TrimSpace(cells[1]) == "Level" {
			continue
		}
		level, msgCell := strings.Trim(strings.TrimSpace(cells[1]), "`"), cells[2]
		if !slices.ContainsFunc(entries, func(e entry) bool {
			return e.file == "internal/webhook/authorization/webhook_authorizer.go" && e.level == level &&
				strings.Contains(msgCell, "`"+e.msg+"`")
		}) {
			problems = append(problems, fmt.Sprintf("row %q under \"## Authorization decisions\" names no message the /authorize handler logs at %s", row, level))
		}
	}
	return problems
}

// TestRejectionRowsCheckLevels mutates the level of each pre-evaluation row
// and expects rejectionRowProblems to report it.
func TestRejectionRowsCheckLevels(t *testing.T) {
	entries, _ := collect(t)
	data, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	section := doc[strings.Index(doc, "## Authorization decisions"):strings.Index(doc, "### Authorization decision fields")]
	if p := rejectionRowProblems(section, entries); len(p) > 0 {
		t.Fatalf("unmutated section has problems: %v", p)
	}
	rows := 0
	for _, row := range strings.Split(section, "\n") {
		cells := strings.Split(row, "|")
		if !strings.HasPrefix(row, "| `") || len(cells) < 4 {
			continue
		}
		rows++
		level := strings.TrimSpace(cells[1])
		for _, wrong := range []string{"`error`", "`V(0)`", "`V(1)`", "`V(2)`", "—"} {
			if wrong == level {
				continue
			}
			mutated := strings.Replace(section, row, strings.Replace(row, level, wrong, 1), 1)
			if len(rejectionRowProblems(mutated, entries)) == 0 {
				t.Errorf("changing the level of %q to %s was not detected", row, wrong)
			}
		}
	}
	if rows == 0 {
		t.Fatal("no pre-evaluation rows found")
	}
}

// checkPersonalData requires every logged key to be either in the
// personal-data table or in notPersonalKeys, and neither list to name a key
// that is not logged.
func checkPersonalData(t *testing.T, doc string, codeKeys map[string]bool) {
	t.Helper()
	const heading = "## Fields that can hold personal data"
	table := tableKeys(t, doc, heading)
	for k := range codeKeys {
		if !slices.Contains(table, k) && !slices.Contains(notPersonalKeys, k) {
			t.Errorf("log key %q is neither under %q nor in notPersonalKeys (hack/logref/logref_test.go): classify it", k, heading)
		}
	}
	for _, k := range table {
		if !codeKeys[k] {
			t.Errorf("%q under %q is not logged", k, heading)
		}
		if slices.Contains(notPersonalKeys, k) {
			t.Errorf("%q is both under %q and in notPersonalKeys", k, heading)
		}
	}
	for _, k := range notPersonalKeys {
		if !codeKeys[k] {
			t.Errorf("notPersonalKeys lists %q, which no log call uses: remove it", k)
		}
	}
}

// checkPersonalDataColumns requires every row of the personal-data table to
// name a personal-data class and data subject of the platform logging
// contract, and the least verbose level that logs the key.
func checkPersonalDataColumns(t *testing.T, doc string, entries []entry, withValues map[string][]string) {
	t.Helper()
	const heading = "## Fields that can hold personal data"
	section := doc[strings.Index(doc, heading):]
	section = section[:strings.Index(section, "\n## ")]
	rows := 0
	for _, row := range strings.Split(section, "\n") {
		cells := strings.Split(row, "|")
		if !strings.HasPrefix(row, "| `") {
			continue
		}
		rows++
		if len(cells) != 7 {
			t.Errorf("row %q under %q needs the columns Key, Class, Data subject, From level and Content", row, heading)
			continue
		}
		key, class, subject, level := strings.Trim(strings.TrimSpace(cells[1]), "`"), strings.TrimSpace(cells[2]),
			strings.TrimSpace(cells[3]), strings.Trim(strings.TrimSpace(cells[4]), "`")
		if class != "`tenant-pii`" && class != "`customer-data`" {
			t.Errorf("%q under %q: class %s is not `tenant-pii` or `customer-data`", key, heading, class)
		}
		if !slices.Contains([]string{"`operator`", "`tenant-user`", "`end-customer`"}, subject) {
			t.Errorf("%q under %q: data subject %s is not `operator`, `tenant-user` or `end-customer`", key, heading, subject)
		}
		if want := leastVerboseLevel(key, entries, withValues); level != want {
			t.Errorf("%q under %q: level is %s, but the least verbose level that logs it is %s", key, heading, level, want)
		}
	}
	if rows == 0 {
		t.Fatalf("%s: no rows under %q", docPath, heading)
	}
}

// leastVerboseLevel returns the least verbose level of the lines that carry
// key, as a call key or through WithValues in the file of the line.
func leastVerboseLevel(key string, entries []entry, withValues map[string][]string) string {
	best, bestRank := "", 1<<30
	for _, e := range entries {
		if !slices.Contains(e.keys, key) && !slices.Contains(withValues[e.file], key) {
			continue
		}
		rank := -1 // error
		if e.level != "error" {
			rank, _ = strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(e.level, "V("), ")"))
		}
		if rank < bestRank {
			best, bestRank = e.level, rank
		}
	}
	return best
}
