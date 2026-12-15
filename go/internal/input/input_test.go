package input

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.csv")
	os.WriteFile(p, []byte("ip,other\n8.8.8.8,a\n::ffff:8.8.8.8,b\n127.0.0.1,c\n"), 0600)
	m, b, e := Load(p)
	if e != nil || b != 1 || m["8.8.8.8"] != 2 {
		t.Fatal(m, b, e)
	}
}
