/**
 * @file myers.go
 * @brief Pure-Go O(ND) Myers line-level diff algorithm producing side-by-side aligned rows and unified diff patches.
 * @ingroup textdiff
 */
package textdiff

import (
	"fmt"
	"strings"
)

// RowKind classifies a paired row in a side-by-side diff view.
type RowKind string

const (
	RowEqual    RowKind = "equal"
	RowAdded    RowKind = "added"
	RowRemoved  RowKind = "removed"
	RowModified RowKind = "modified"
)

// SideBySideRow represents one horizontally aligned pair of lines in the Side-by-Side Diff Viewer.
type SideBySideRow struct {
	Kind      RowKind
	LeftLine  int // 1-based line number, or 0 when absent on left
	RightLine int // 1-based line number, or 0 when absent on right
	LeftText  string
	RightText string
}

// Summary aggregates line-level additions, removals, modifications, and unchanged counts.
type Summary struct {
	EqualLines    int
	AddedLines    int
	RemovedLines  int
	ModifiedPairs int
	Identical     bool
}

type editOp int

const (
	opEqual editOp = iota
	opDelete
	opInsert
)

type rawEdit struct {
	op    editOp
	left  int // 0-based index in left lines
	right int // 0-based index in right lines
	text  string
}

func splitLinesNormalized(s string) []string {
	if s == "" {
		return nil
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return []string{""}
	}
	return strings.Split(norm, "\n")
}

// myersEdits computes a shortest edit script between a and b using Eugene Myers' O(ND) algorithm.
// For huge inputs exceeding maxMatrixProduct, it safely falls back to prefix/suffix trimming + linear hunk emission.
func myersEdits(a, b []string) []rawEdit {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}

	// Fast common prefix and common suffix stripping
	prefix := 0
	for prefix < n && prefix < m && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < (n-prefix) && suffix < (m-prefix) && a[n-1-suffix] == b[m-1-suffix] {
		suffix++
	}

	var out []rawEdit
	for i := 0; i < prefix; i++ {
		out = append(out, rawEdit{op: opEqual, left: i, right: i, text: a[i]})
	}

	midA := a[prefix : n-suffix]
	midB := b[prefix : m-suffix]

	if len(midA) == 0 {
		for j, line := range midB {
			out = append(out, rawEdit{op: opInsert, left: -1, right: prefix + j, text: line})
		}
	} else if len(midB) == 0 {
		for i, line := range midA {
			out = append(out, rawEdit{op: opDelete, left: prefix + i, right: -1, text: line})
		}
	} else {
		midEdits := myersCore(midA, midB, prefix, prefix)
		out = append(out, midEdits...)
	}

	for i := 0; i < suffix; i++ {
		li := n - suffix + i
		ri := m - suffix + i
		out = append(out, rawEdit{op: opEqual, left: li, right: ri, text: a[li]})
	}
	return out
}

func myersCore(a, b []string, baseA, baseB int) []rawEdit {
	n, m := len(a), len(b)
	maxD := n + m
	if maxD > 1000 {
		// Bounded linear fallback for 1000+ changed-line blobs preventing quadratic O(D^2) memory amplification
		fallback := make([]rawEdit, 0, n+m)
		for i, line := range a {
			fallback = append(fallback, rawEdit{op: opDelete, left: baseA + i, right: -1, text: line})
		}
		for j, line := range b {
			fallback = append(fallback, rawEdit{op: opInsert, left: -1, right: baseB + j, text: line})
		}
		return fallback
	}

	offset := maxD
	v := make([]int, 2*maxD+1)
	trace := make([][]int, 0, min(maxD+1, 256))

	foundD := maxD
	for d := 0; d <= maxD; d++ {
		if d == 0 {
			trace = append(trace, nil)
		} else {
			// Store only the active diagonal window [-(d-1) .. +(d-1)] from step d-1!
			half := d - 1
			win := make([]int, 2*half+1)
			copy(win, v[offset-half:offset+half+1])
			trace = append(trace, win)
		}

		for k := -d; k <= d; k += 2 {
			idx := k + offset
			var x int
			if k == -d || (k != d && v[idx-1] < v[idx+1]) {
				x = v[idx+1]
			} else {
				x = v[idx-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[idx] = x
			if x >= n && y >= m {
				foundD = d
				break
			}
		}
		if foundD == d {
			break
		}
	}

	// Backtrack across compact diagonal-window snapshots
	var rev []rawEdit
	x, y := n, m
	for d := foundD; d > 0; d-- {
		prevWin := trace[d]
		half := d - 1
		prevAt := func(diag int) int {
			return prevWin[diag+half]
		}
		k := x - y
		var prevK int
		if k == -d || (k != d && prevAt(k-1) < prevAt(k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := prevAt(prevK)
		prevY := prevX - prevK

		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, rawEdit{op: opEqual, left: baseA + x, right: baseB + y, text: a[x]})
		}
		if x == prevX {
			y--
			rev = append(rev, rawEdit{op: opInsert, left: -1, right: baseB + y, text: b[y]})
		} else {
			x--
			rev = append(rev, rawEdit{op: opDelete, left: baseA + x, right: -1, text: a[x]})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, rawEdit{op: opEqual, left: baseA + x, right: baseB + y, text: a[x]})
	}

	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// SideBySide computes horizontally paired SideBySideRow items (coalescing adjacent delete+insert blocks into RowModified pairs)
// along with line-level Summary statistics.
func SideBySide(leftText, rightText string) ([]SideBySideRow, Summary) {
	a := splitLinesNormalized(leftText)
	b := splitLinesNormalized(rightText)
	edits := myersEdits(a, b)

	var rows []SideBySideRow
	var sum Summary

	i := 0
	for i < len(edits) {
		e := edits[i]
		if e.op == opEqual {
			rows = append(rows, SideBySideRow{
				Kind:      RowEqual,
				LeftLine:  e.left + 1,
				RightLine: e.right + 1,
				LeftText:  e.text,
				RightText: e.text,
			})
			sum.EqualLines++
			i++
			continue
		}

		// Collect contiguous run of deletes followed by contiguous run of inserts so replaced blocks align side-by-side
		var dels []rawEdit
		var ins []rawEdit
		for i < len(edits) && edits[i].op == opDelete {
			dels = append(dels, edits[i])
			i++
		}
		for i < len(edits) && edits[i].op == opInsert {
			ins = append(ins, edits[i])
			i++
		}

		pairLen := max(len(dels), len(ins))
		for p := 0; p < pairLen; p++ {
			hasDel := p < len(dels)
			hasIns := p < len(ins)
			switch {
			case hasDel && hasIns:
				rows = append(rows, SideBySideRow{
					Kind:      RowModified,
					LeftLine:  dels[p].left + 1,
					RightLine: ins[p].right + 1,
					LeftText:  dels[p].text,
					RightText: ins[p].text,
				})
				sum.ModifiedPairs++
			case hasDel:
				rows = append(rows, SideBySideRow{
					Kind:     RowRemoved,
					LeftLine: dels[p].left + 1,
					LeftText: dels[p].text,
				})
				sum.RemovedLines++
			case hasIns:
				rows = append(rows, SideBySideRow{
					Kind:      RowAdded,
					RightLine: ins[p].right + 1,
					RightText: ins[p].text,
				})
				sum.AddedLines++
			}
		}
	}

	sum.Identical = sum.AddedLines == 0 && sum.RemovedLines == 0 && sum.ModifiedPairs == 0
	return rows, sum
}

// UnifiedDiff generates a standard `diff -u` style unified patch with contextLines surrounding each changed hunk.
func UnifiedDiff(leftLabel, rightLabel, leftText, rightText string, contextLines int) string {
	if contextLines < 0 {
		contextLines = 3
	} else if contextLines > 10000 {
		contextLines = 10000
	}
	a := splitLinesNormalized(leftText)
	b := splitLinesNormalized(rightText)
	edits := myersEdits(a, b)
	if len(edits) == 0 {
		return ""
	}

	hasChange := false
	for _, e := range edits {
		if e.op != opEqual {
			hasChange = true
			break
		}
	}
	if !hasChange {
		return ""
	}

	if leftLabel == "" {
		leftLabel = "a/left"
	}
	if rightLabel == "" {
		rightLabel = "b/right"
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", leftLabel, rightLabel)

	// Partition edits into hunks with contextLines padding
	keep := make([]bool, len(edits))
	for idx, e := range edits {
		if e.op != opEqual {
			lo := max(0, idx-contextLines)
			hi := min(len(edits)-1, idx+contextLines)
			for k := lo; k <= hi; k++ {
				keep[k] = true
			}
		}
	}

	i := 0
	for i < len(edits) {
		if !keep[i] {
			i++
			continue
		}
		j := i
		for j < len(edits) && keep[j] {
			j++
		}
		hunk := edits[i:j]

		startA, countA := 0, 0
		startB, countB := 0, 0
		for _, he := range hunk {
			if he.op == opEqual || he.op == opDelete {
				if countA == 0 {
					startA = he.left + 1
				}
				countA++
			}
			if he.op == opEqual || he.op == opInsert {
				if countB == 0 {
					startB = he.right + 1
				}
				countB++
			}
		}
		if countA == 0 && startA == 0 {
			startA = 1
		}
		if countB == 0 && startB == 0 {
			startB = 1
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", startA, countA, startB, countB)
		for _, he := range hunk {
			switch he.op {
			case opEqual:
				out.WriteByte(' ')
			case opDelete:
				out.WriteByte('-')
			case opInsert:
				out.WriteByte('+')
			}
			out.WriteString(he.text)
			out.WriteByte('\n')
		}
		i = j
	}
	return out.String()
}
