package pii

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoPIIInLogStatements(t *testing.T) {
	root := "."
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() && strings.HasPrefix(info.Name(), ".") && info.Name() != "." {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if strings.Contains(path, "vendor") {
			return nil
		}

		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.AllErrors)
		if err != nil {
			return nil
		}

		piiPatterns := []string{
			"DOB", "date.of.birth", "Fayda.FIN", "fayda_fin",
			"SSN", "social.security", "Passport.Number", "passport_number",
			"credit.card", "pan_card", "aadhaar", "driver.license",
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			funcName := ""
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				funcName = fn.Name
			case *ast.SelectorExpr:
				funcName = fn.Sel.Name
			default:
				return true
			}

			if funcName != "Info" && funcName != "Error" && funcName != "Warn" &&
				funcName != "Debug" && funcName != "Log" && funcName != "Printf" &&
				funcName != "Sprintf" && funcName != "Fprintf" {
				return true
			}

			for _, arg := range call.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val := lit.Value
				for _, pattern := range piiPatterns {
					if strings.Contains(strings.ToLower(val), strings.ToLower(pattern)) {
						t.Errorf("%s: possible PII in log/format call: %s contains %q",
							fset.Position(call.Pos()), path, pattern)
					}
				}
			}
			return true
		})
		return nil
	})
}
