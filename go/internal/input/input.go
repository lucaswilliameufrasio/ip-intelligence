package input

import (
	"bufio"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"ip-intelligence/internal/ipinfo"
)

// Load reads TXT (one IP per line) or CSV with an ip/clientIp/
// httpRequest.clientIp header and returns per-IP event counts and invalid rows.
func Load(path string) (map[string]int, int, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, 0, e
	}
	defer f.Close()
	out := map[string]int{}
	bad := 0
	add := func(s string) {
		ip, e := ipinfo.ParseIP(s)
		if e != nil {
			bad++
			return
		}
		out[ip]++
	}
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1
		h, e := r.Read()
		if e != nil {
			return nil, 0, e
		}
		col := -1
		for i, v := range h {
			v = strings.TrimPrefix(strings.TrimSpace(v), "\ufeff")
			if strings.EqualFold(v, "ip") || strings.EqualFold(v, "clientIp") || strings.EqualFold(v, "httpRequest.clientIp") {
				col = i
				break
			}
		}
		if col < 0 {
			return nil, 0, errors.New("CSV requires ip/clientIp/httpRequest.clientIp header")
		}
		for {
			row, e := r.Read()
			if e == io.EOF {
				break
			}
			if e != nil {
				return nil, 0, e
			}
			if col >= len(row) {
				bad++
				continue
			}
			add(row[col])
		}
	} else {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			add(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		}
		if e := scanner.Err(); e != nil {
			return nil, 0, e
		}
	}
	return out, bad, nil
}
