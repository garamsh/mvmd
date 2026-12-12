package machineapi_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var backticked = regexp.MustCompile("`([^`]+)`")

// supplies returns, for each row of conformance.md's "What an implementation supplies" table,
// the field its first cell names and the names backticked in its second.
func supplies(t *testing.T) map[string][]string {
	t.Helper()
	b, err := os.ReadFile("conformance.md")
	require.NoError(t, err)
	out := map[string][]string{}
	in := false
	for l := range strings.SplitSeq(string(b), "\n") {
		switch {
		case l == "## What an implementation supplies":
			in = true
		case in && strings.HasPrefix(l, "#"):
			in = false
		case in:
			if m := firstCell.FindStringSubmatch(l); m != nil {
				cells := strings.Split(l, "|")
				require.Len(t, cells, 4, "a row of two cells: %s", l)
				var names []string
				for _, n := range backticked.FindAllStringSubmatch(cells[2], -1) {
					names = append(names, n[1])
				}
				out[m[1]] = names
			}
		}
	}
	return out
}

// suite returns the fields of machineapitest.Config and the scenarios: the exported functions of
// machineapitest that take a Config.
func suite(t *testing.T) (fields, scenarios map[string]bool) {
	t.Helper()
	fields, scenarios = map[string]bool{}, map[string]bool{}
	files, err := filepath.Glob(filepath.Join("machineapitest", "*.go"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	fset := token.NewFileSet()
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, 0)
		require.NoError(t, err)
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.TypeSpec:
				if s, ok := n.Type.(*ast.StructType); ok && n.Name.Name == "Config" {
					for _, field := range s.Fields.List {
						for _, name := range field.Names {
							fields[name.Name] = true
						}
					}
				}
			case *ast.FuncDecl:
				params := n.Type.Params.List
				if n.Recv == nil && n.Name.IsExported() && n.Name.Name != "Run" && len(params) == 2 {
					if id, ok := params[1].Type.(*ast.Ident); ok && id.Name == "Config" {
						scenarios[n.Name.Name] = true
					}
				}
			}
			return true
		})
	}
	return fields, scenarios
}

func TestConformance_NamesTheScenariosThatNeedEachConfigField(t *testing.T) {
	fields, scenarios := suite(t)
	require.Contains(t, fields, "Symlink", "the scan found Config's fields")
	require.Contains(t, fields, "SharedAliasDomain", "and each of the names one line declares")
	require.Contains(t, scenarios, "FileWrites", "the scan found the scenarios")
	require.Contains(t, scenarios, "FileReads", "the scan found the scenarios")
	require.NotContains(t, scenarios, "Run", "and not Run, which runs them")

	rows := supplies(t)
	got := map[string]bool{}
	for field, names := range rows {
		got[field] = true
		for _, name := range names {
			require.Contains(t, scenarios, name, "the row of %s names a scenario", field)
		}
	}
	require.Equal(t, fields, got, "conformance.md §What an implementation supplies has a row for each field of Config, and no other")
}
