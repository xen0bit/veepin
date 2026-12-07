package livingreadme

import (
	"strings"
	"testing"
)

// A quarantined cell's skip doesn't stop a run publishing, and the cell shows
// its quarantine rather than a mark.
func TestQuarantinedCellsSkipWithoutBlocking(t *testing.T) {
	var q interopCell
	for _, row := range interopMatrix {
		if row.Client.Quarantined != "" {
			q = row.Client
		}
	}
	if q.Quarantined == "" {
		t.Skip("no cell is quarantined")
	}
	run := `{"Action":"skip","Test":"` + q.Tests[0] + `"}` + "\n"
	if got := SkippedMatrixTests(run); len(got) != 0 {
		t.Fatalf("a quarantined skip blocked publishing: %v", got)
	}
	if got := renderCell(q, ParseTestResults(run)); got != q.Quarantined || strings.Contains(got, "✗") {
		t.Fatalf("rendered %q, want %q", got, q.Quarantined)
	}
}
