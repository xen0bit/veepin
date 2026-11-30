package veepin

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEverySessionCanBeKicked: a server that opens a session registers how
// to end it from outside (client.SessionHub.SetSessionEnder), so a person
// can disconnect anyone the edge reports. A server added without one would
// leave its sessions out of reach, and nothing else would notice.
func TestEverySessionCanBeKicked(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "client/") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(b)
		if strings.Count(src, "OpenSession(client.SessionEvent{") > strings.Count(src, "SetSessionEnder(") {
			t.Errorf("%s opens sessions it registers no ender for", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
