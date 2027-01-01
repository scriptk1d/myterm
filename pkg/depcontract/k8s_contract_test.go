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

	"myterm/pkg/k8sproto"
	"myterm/pkg/protocol"
)

// Compile-time structural contract assertions for pkg/k8sproto.
var (
	_ protocol.Driver        = (*k8sproto.Driver)(nil)
	_ protocol.StreamSession = (*k8sproto.Session)(nil)
	_ protocol.VFSSession    = (*k8sproto.Session)(nil)
	_ protocol.TunnelSession = (*k8sproto.Session)(nil)
)

func TestK8sPackageZeroUIAndZeroWorkbenchCouplingContract(t *testing.T) {
	k8sDir := filepath.Join("..", "k8sproto")
	entries, err := os.ReadDir(k8sDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", k8sDir, err)
	}
	fset := token.NewFileSet()
	parsedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") {
			continue
		}
		full := filepath.Join(k8sDir, ent.Name())
		af, err := parser.ParseFile(fset, full, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile %s: %v", full, err)
		}
		parsedCount++
		for _, imp := range af.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("pkg/k8sproto/%s must be 100%% Pure-Go (CGO_ENABLED=0), found import \"C\"", ent.Name())
			}
			if strings.Contains(p, "nothing/") ||
				strings.Contains(p, "egoist/"+"mygo") ||
				strings.HasPrefix(p, "myterm/pkg/workbench") ||
				strings.HasPrefix(p, "myterm/pkg/wb") ||
				strings.HasPrefix(p, "myterm/modules/") {
				t.Fatalf("pkg/k8sproto/%s violates headless protocol isolation by importing %q", ent.Name(), p)
			}
		}
	}
	if parsedCount == 0 {
		t.Fatal("expected Go source files in pkg/k8sproto")
	}
}
