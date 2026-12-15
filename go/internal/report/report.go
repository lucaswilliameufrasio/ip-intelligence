package report

import (
	"encoding/csv"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Val formats an optional boolean as true, false or unknown.
func Val(v *bool) string {
	if v == nil {
		return "unknown"
	}
	return strconv.FormatBool(*v)
}

// IntVal formats an optional integer, returning an empty string when nil.
func IntVal(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

// Safe prefixes spreadsheet formula-like values with a single quote.
func Safe(s string) string {
	if trimmed := strings.TrimLeft(s, " \ufeff"); len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

// WriteReport replaces the directory entry only after a complete write,
// without following an existing report symlink or exposing partial data.
func WriteReport(path string, write func(io.Writer) error) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".report-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = write(f)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// WriteCSV writes a sanitized CSV report atomically.
func WriteCSV(path string, header []string, rows [][]string) error {
	return WriteReport(path, func(f io.Writer) error {
		w := csv.NewWriter(f)
		if e := w.Write(header); e != nil {
			return e
		}
		for _, row := range rows {
			for i := range row {
				row[i] = Safe(row[i])
			}
			if e := w.Write(row); e != nil {
				return e
			}
		}
		w.Flush()
		return w.Error()
	})
}

type Counts struct {
	AttackIPs     int `json:"attack_ips"`
	ControlIPs    int `json:"control_ips"`
	AttackEvents  int `json:"attack_events"`
	ControlEvents int `json:"control_events"`
}

// Add accumulates attack and control totals under key, defaulting to unknown.
func Add(m map[string]*Counts, k string, a, b int) {
	if k == "" {
		k = "unknown"
	}
	if m[k] == nil {
		m[k] = &Counts{}
	}
	x := m[k]
	if a > 0 {
		x.AttackIPs++
		x.AttackEvents += a
	}
	if b > 0 {
		x.ControlIPs++
		x.ControlEvents += b
	}
}
