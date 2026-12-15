package app

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReportPartialLookup(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.txt")
	control := filepath.Join(dir, "control.csv")
	out := filepath.Join(dir, "report")
	if err := os.WriteFile(input, []byte("\ufeff8.8.8.8\ninvalid,line\n::ffff:8.8.8.8\n1.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(control, []byte("clientIp\n8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var ips []string
		if err := json.NewDecoder(r.Body).Decode(&ips); err != nil || strings.Join(ips, ",") != "1.1.1.1,8.8.8.8" || r.URL.Path != "/batch" {
			t.Errorf("unexpected batch %v: %v", ips, err)
		}
		w.Write([]byte(`{"1.1.1.1":{"ip":"1.1.1.1","error":"failed"},"8.8.8.8":{"ip":"8.8.8.8","as":{"asn":"AS15169"},"as_name":" =1+1","is_hosting":false}}`))
	}))
	defer s.Close()
	args := []string{"-input", input, "-control", control, "-out", out, "-plan", "core"}
	t.Setenv("IPINFO_TOKEN", "")
	if err := Run(append(args, "-dry-run"), s.URL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPINFO_TOKEN", "test")
	if err := Run(append(args, "-max-ips", "1"), s.URL); err == nil {
		t.Fatal("cost limit ignored")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || requests.Load() != 0 {
		t.Fatal("preflight caused side effects")
	}
	if err := Run(args, s.URL); err == nil || !strings.Contains(err.Error(), "partial lookup") || requests.Load() != 1 {
		t.Fatal("expected partial result from one request", err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	rows, err := csv.NewReader(strings.NewReader(read("ips.csv"))).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][3] != "unavailable" || rows[2][7] != "' =1+1" {
		t.Fatal(rows, err)
	}
	if groups := read("groups.csv"); !strings.Contains(groups, "asn,AS15169,1,1,2,1\n") || !strings.Contains(groups, "hosting,false,1,1,2,1\n") {
		t.Fatal(groups)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(read("summary.json")), &summary); err != nil || summary["invalid_attack_rows"] != 1.0 || summary["unavailable_ips"] != 1.0 {
		t.Fatal(summary, err)
	}
}
