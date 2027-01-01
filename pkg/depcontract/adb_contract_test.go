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

	"myterm/pkg/adb"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

// Compile-time structural contract assertions for pkg/adb.
var (
	_ protocol.Driver           = (*adb.Driver)(nil)
	_ protocol.StreamSession    = (*adb.Session)(nil)
	_ protocol.VFSSession       = (*adb.Session)(nil)
	_ protocol.TunnelSession    = (*adb.Session)(nil)
	_ remotedesk.DesktopSession = (*adb.Session)(nil)
)

func TestADBPackageZeroUIAndZeroWorkbenchCouplingContract(t *testing.T) {
	adbDir := filepath.Join("..", "adb")
	entries, err := os.ReadDir(adbDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", adbDir, err)
	}
	fset := token.NewFileSet()
	parsedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") {
			continue
		}
		full := filepath.Join(adbDir, ent.Name())
		af, err := parser.ParseFile(fset, full, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile %s: %v", full, err)
		}
		parsedCount++
		for _, imp := range af.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("pkg/adb/%s must be 100%% Pure-Go (CGO_ENABLED=0), found import \"C\"", ent.Name())
			}
			if strings.Contains(p, "nothing/") ||
				strings.Contains(p, "egoist/"+"mygo") ||
				strings.HasPrefix(p, "myterm/pkg/workbench") ||
				strings.HasPrefix(p, "myterm/pkg/wb") ||
				strings.HasPrefix(p, "myterm/modules/") {
				t.Fatalf("pkg/adb/%s violates headless protocol isolation by importing %q", ent.Name(), p)
			}
		}
	}
	if parsedCount == 0 {
		t.Fatal("expected Go source files in pkg/adb")
	}
}
