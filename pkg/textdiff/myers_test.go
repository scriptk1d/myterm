package textdiff_test

import (
	"strings"
	"testing"

	"myterm/pkg/textdiff"
)

func TestSideBySideAndUnifiedMyersDiff(t *testing.T) {
	left := "server {\n    listen 80;\n    server_name old.example.com;\n    root /var/www/html;\n}\n"
	right := "server {\n    listen 443 ssl;\n    server_name new.example.com;\n    ssl_certificate /etc/ssl/cert.pem;\n    root /var/www/html;\n}\n"

	rows, sum := textdiff.SideBySide(left, right)
	if sum.Identical {
		t.Fatal("expected non-identical diff summary")
	}
	if sum.EqualLines != 3 || sum.ModifiedPairs != 2 || sum.AddedLines != 1 || sum.RemovedLines != 0 {
		t.Fatalf("unexpected diff summary: %+v (rows=%+v)", sum, rows)
	}

	patch := textdiff.UnifiedDiff("local/nginx.conf", "remote/nginx.conf", left, right, 2)
	if !strings.Contains(patch, "--- local/nginx.conf") ||
		!strings.Contains(patch, "-    listen 80;") ||
		!strings.Contains(patch, "+    listen 443 ssl;") ||
		!strings.Contains(patch, "+    ssl_certificate /etc/ssl/cert.pem;") {
		t.Fatalf("unexpected unified diff patch:\n%s", patch)
	}

	_, eqSum := textdiff.SideBySide("same\nlines\n", "same\r\nlines\r\n")
	if !eqSum.Identical {
		t.Fatalf("CRLF vs LF identical content must report Identical=true: %+v", eqSum)
	}
}
