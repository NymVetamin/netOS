package manage

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestCommandDispatcherInventory(t *testing.T) {
	registry, err := os.ReadFile("../../../docs/cli-contracts.tsv")
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]bool{}
	for _, row := range strings.Split(strings.TrimSpace(string(registry)), "\n")[1:] {
		command, _, _ := strings.Cut(row, "\t")
		expected[command] = true
	}
	// Execute handles help before the switch, including the empty command line.
	delete(expected, "help")
	source, err := parser.ParseFile(token.NewFileSet(), "manage.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range source.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Execute" {
			continue
		}
		for _, stmt := range fn.Body.List {
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			// Only the command dispatcher has a default (unknown command).
			if !slices.ContainsFunc(sw.Body.List, func(stmt ast.Stmt) bool { return stmt.(*ast.CaseClause).List == nil }) {
				continue
			}
			for _, branch := range sw.Body.List {
				clause := branch.(*ast.CaseClause)
				for _, item := range clause.List {
					lit, ok := item.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("unrecognized command expression at %v", item.Pos())
					}
					name, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					if !strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "internal-") {
						if !expected[name] {
							t.Errorf("public command missing from registry: %s", name)
						}
						delete(expected, name)
					}
				}
			}
			for command := range expected {
				t.Errorf("registered command missing from dispatcher: %s", command)
			}
			return
		}
	}
	t.Fatal("command dispatcher missing")
}
