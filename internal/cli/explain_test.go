package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"jailops.net/jailops/sdk/api"
)

// codesInSource lists every constant of type Code declared in sdk/api/errors.go.
func codesInSource(t *testing.T) []api.Code {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "../../sdk/api/errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []api.Code
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			id, ok := vs.Type.(*ast.Ident)
			if !ok || id.Name != "Code" {
				continue
			}
			for _, v := range vs.Values {
				if lit, ok := v.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					out = append(out, api.Code(s))
				}
			}
		}
	}
	return out
}

func TestExplainCoversEveryCode(t *testing.T) {
	codes := codesInSource(t)
	if len(codes) < 20 {
		t.Fatalf("found only %d codes in errors.go; the parser is wrong", len(codes))
	}
	seen := map[api.Code]bool{}
	for _, e := range explanations {
		if seen[e.Code] {
			t.Errorf("duplicate explanation for %s", e.Code)
		}
		seen[e.Code] = true
		if e.Cause == "" || e.Fix == "" {
			t.Errorf("%s: cause and fix are required", e.Code)
		}
	}
	for _, c := range codes {
		if !seen[c] {
			t.Errorf("api code %q has no explanation: add it to explanations in explain.go", c)
		}
		delete(seen, c)
	}
	for c := range seen {
		t.Errorf("explanation for %q, which is not an api code", c)
	}
}

// Documented exit statuses, written out independently of the code.
func TestExitCodesPerAPICode(t *testing.T) {
	want := map[api.Code]int{
		api.CodeInvalid: ExitUsage, api.CodeDataLoss: ExitUsage, api.CodeKeyNotEscrowed: ExitUsage, api.CodePlaintextDenied: ExitUsage,
		api.CodeUnauthorized: ExitAuth, api.CodeForbidden: ExitAuth, api.CodeRateLimited: ExitAuth, api.CodeBadPassphrase: ExitAuth, api.CodeNotManaged: ExitUnsupported,
		api.CodeNotFound:      ExitNotFound,
		api.CodeAlreadyExists: ExitConflict, api.CodePreconditionFailed: ExitConflict, api.CodeBusy: ExitConflict, api.CodeIPConflict: ExitConflict,
		api.CodeQuotaExceeded: ExitConflict, api.CodeMaintenance: ExitConflict, api.CodeMissingChunks: ExitConflict, api.CodeLeaseExpired: ExitConflict, api.CodeLocked: ExitConflict,
		api.CodePoolExhausted: ExitConflict, api.CodeImageInUse: ExitConflict, api.CodeMergeConflict: ExitConflict, api.CodeChainBroken: ExitConflict,
		api.CodeUnsupported: ExitUnsupported, api.CodeUnverified: ExitUnsupported, api.CodeZFSIncompatible: ExitUnsupported, api.CodeVersionSkew: ExitUnsupported,
		api.CodeInternal: ExitInternal, api.CodeInterrupted: ExitInternal, api.CodeStepFailed: ExitFailure, api.CodeRequirementFailed: ExitFailure,
	}
	for _, c := range codesInSource(t) {
		w, ok := want[c]
		if !ok {
			t.Errorf("code %s has no documented exit status in this test", c)
			continue
		}
		if got := exitForCode(c); got != w {
			t.Errorf("%s: exit %d, want %d", c, got, w)
		}
		if got := ExitCode(api.Errorf(c, "x")); got != w {
			t.Errorf("%s via ExitCode: %d", c, got)
		}
	}
	distinct := map[int]bool{}
	for _, c := range allExitCodes {
		distinct[c] = true
	}
	if len(distinct) != 12 {
		t.Fatal("exit codes are not distinct")
	}
}

// allExitCodes are the exit statuses of the CLI, as the freeze lists them.
var allExitCodes = []int{ExitOK, ExitFailure, ExitUsage, ExitAuth, ExitNotFound, ExitConflict, ExitUnsupported, ExitInternal,
	ExitUndecided, ExitBlocked, ExitCritical, ExitNotRun}

// The EXIT STATUS of `jailops --help` and of every man page names every exit status.
func TestExitStatusListsEveryCode(t *testing.T) {
	for _, c := range allExitCodes {
		if !strings.Contains("\n"+exitStatus, "\n"+strconv.Itoa(c)+"\t") {
			t.Errorf("exit status %d is not in the EXIT STATUS list", c)
		}
	}
}
