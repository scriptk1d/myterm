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

	"myterm/pkg/hdc"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

// Compile-time structural contract assertions for pkg/hdc.
var (
	_ protocol.Driver           = (*hdc.Driver)(nil)
	_ protocol.StreamSession    = (*hdc.Session)(nil)
	_ protocol.VFSSession       = (*hdc.Session)(nil)
	_ protocol.TunnelSession    = (*hdc.Session)(nil)
	_ remotedesk.DesktopSession = (*hdc.Session)(nil)
)

func TestHDCPackageZeroUIAndZeroWorkbenchCouplingContract(t *testing.T) {
	hdcDir := filepath.Join("..", "hdc")
	entries, err := os.ReadDir(hdcDir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", hdcDir, err)
	}
	fset := token.NewFileSet()
	parsedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") {
			continue
		}
		full := filepath.Join(hdcDir, ent.Name())
		af, err := parser.ParseFile(fset, full, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile %s: %v", full, err)
		}
		parsedCount++
		for _, imp := range af.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("pkg/hdc/%s must be 100%% Pure-Go (CGO_ENABLED=0), found import \"C\"", ent.Name())
			}
			if strings.Contains(p, "nothing/") ||
				strings.Contains(p, "egoist/"+"mygo") ||
				strings.HasPrefix(p, "myterm/pkg/workbench") ||
				strings.HasPrefix(p, "myterm/pkg/wb") ||
				strings.HasPrefix(p, "myterm/modules/") {
				t.Fatalf("pkg/hdc/%s violates headless protocol isolation by importing %q", ent.Name(), p)
			}
		}
	}
	if parsedCount == 0 {
		t.Fatal("expected Go source files in pkg/hdc")
	}
}
