package input

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.csv")
	os.WriteFile(p, []byte("ip,other\n8.8.8.8,a\n::ffff:8.8.8.8,b\n127.0.0.1,c\n"), 0600)
	m, b, e := Load(p)
	if e != nil || b != 1 || m["8.8.8.8"] != 2 {
		t.Fatal(m, b, e)
	}
}

func TestParseTime(t *testing.T) {
	want := time.Date(2026, 12, 21, 14, 5, 6, 0, time.UTC)
	for _, s := range []string{"2026-12-21T14:05:06Z", "2026-12-21T11:05:06-03:00", "2026-12-21 14:05:06.000", "2026-12-21 14:05:06", "1797861906", "1797861906000", " 1797861906000 "} {
		got, err := ParseTime(s)
		if err != nil || !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "yesterday", "179786190", "21/12/2026 14:05", "2026-12-21"} {
		if _, err := ParseTime(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestLoadTimed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events.csv")
	os.WriteFile(p, []byte("@timestamp,httpRequest.clientIp\n2026-12-21 14:00:00.000,8.8.8.8\n1797861906000,8.8.8.8\nbad,1.1.1.1\n2026-12-21 15:00:00.000,10.0.0.1\n2026-12-21T15:00:00Z,1.1.1.1\n"), 0600)
	counts, events, bad, err := LoadTimed(p)
	if err != nil || bad != 2 || counts["8.8.8.8"] != 2 || counts["1.1.1.1"] != 1 || len(events) != 3 || events[2].IP != "1.1.1.1" {
		t.Fatal(counts, events, bad, err)
	}
	plain := filepath.Join(dir, "plain.csv")
	os.WriteFile(plain, []byte("ip\n8.8.8.8\n"), 0600)
	if _, events, _, err := LoadTimed(plain); err != nil || events != nil {
		t.Fatal("untimed CSV returned events", events, err)
	}
}
