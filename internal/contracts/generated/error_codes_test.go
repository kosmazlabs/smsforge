package generated

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestPublicHTTPErrorLiteralsAreDeclaredInOpenAPI(t *testing.T) {
	t.Parallel()
	root := repositoryRoot(t)
	declared := make(map[string]struct{}, len(CanonicalErrorCodes))
	for _, code := range CanonicalErrorCodes {
		if _, exists := declared[code]; exists {
			t.Fatalf("generated CanonicalErrorCodes contains duplicate %q", code)
		}
		declared[code] = struct{}{}
	}
	if len(declared) == 0 {
		t.Fatal("generated CanonicalErrorCodes is empty")
	}

	type missingUse struct {
		code     string
		location string
	}
	missing := make([]missingUse, 0)
	observed := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(
		path string,
		entry fs.DirEntry,
		walkErr error,
	) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return fmt.Errorf("parse %s: %w", path, parseErr)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || !isProblemWriter(call.Fun) || len(call.Args) < 4 {
				return true
			}
			literal, ok := call.Args[3].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			code, unquoteErr := strconv.Unquote(literal.Value)
			if unquoteErr != nil {
				position := fset.Position(literal.Pos())
				missing = append(missing, missingUse{
					code: "<invalid Go string>", location: relativePosition(root, position),
				})
				return true
			}
			observed++
			if _, exists := declared[code]; !exists {
				position := fset.Position(literal.Pos())
				missing = append(missing, missingUse{
					code: code, location: relativePosition(root, position),
				})
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("inspect public HTTP error literals: %v", err)
	}
	if observed == 0 {
		t.Fatal("no literal writeError/writeBareError calls found under internal/")
	}
	if len(missing) == 0 {
		return
	}
	sort.Slice(missing, func(left, right int) bool {
		if missing[left].code != missing[right].code {
			return missing[left].code < missing[right].code
		}
		return missing[left].location < missing[right].location
	})
	lines := make([]string, 0, len(missing))
	for _, use := range missing {
		lines = append(lines, fmt.Sprintf("%s at %s", use.code, use.location))
	}
	t.Fatalf(
		"public HTTP handlers emit codes absent from OpenAPI CanonicalErrorCode:\n%s",
		strings.Join(lines, "\n"),
	)
}

func isProblemWriter(expression ast.Expr) bool {
	switch function := expression.(type) {
	case *ast.Ident:
		return function.Name == "writeError" || function.Name == "writeBareError"
	case *ast.SelectorExpr:
		return function.Sel.Name == "writeError" || function.Sel.Name == "writeBareError"
	default:
		return false
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("resolve test directory: %v", err)
	}
	for {
		if info, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil && !info.IsDir() {
			return path
		}
		parent := filepath.Dir(path)
		if parent == path {
			t.Fatal("repository root containing go.mod was not found")
		}
		path = parent
	}
}

func relativePosition(root string, position token.Position) string {
	path, err := filepath.Rel(root, position.Filename)
	if err != nil {
		path = position.Filename
	}
	return fmt.Sprintf("%s:%d", filepath.ToSlash(path), position.Line)
}
