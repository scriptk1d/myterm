// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/ipmi"
	"myterm/pkg/protocol"
)

// Compile-time structural contract assertions for pkg/ipmi.
var (
	_ protocol.Driver        = (*ipmi.Driver)(nil)
	_ protocol.StreamSession = (*ipmi.Session)(nil)
)

func TestIPMIPackageZeroUIAndZeroWorkbenchCouplingContract(t *testing.T) {
	dir := filepath.Join("..", "ipmi")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	parsedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") {
			continue
		}
		full := filepath.Join(dir, ent.Name())
		af, err := parser.ParseFile(fset, full, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile %s: %v", full, err)
		}
		parsedCount++
		for _, imp := range af.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("pkg/ipmi/%s must be 100%% Pure-Go (CGO_ENABLED=0), found import \"C\"", ent.Name())
			}
			if strings.Contains(p, "nothing/") ||
				strings.Contains(p, "egoist/"+"mygo") ||
				strings.HasPrefix(p, "myterm/pkg/workbench") ||
				strings.HasPrefix(p, "myterm/pkg/wb") ||
				strings.HasPrefix(p, "myterm/modules/") {
				t.Fatalf("pkg/ipmi/%s violates headless protocol isolation by importing %q", ent.Name(), p)
			}
		}
	}
	if parsedCount == 0 {
		t.Fatal("expected Go source files in pkg/ipmi")
	}
}
