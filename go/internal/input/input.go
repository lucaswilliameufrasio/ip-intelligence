package input

import (
	"bufio"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ip-intelligence/internal/ipinfo"
)

// Event is one input row with a timestamp.
type Event struct {
	IP string
	T  time.Time
}

// Load reads TXT (one IP per line) or CSV with an ip/clientIp/
// httpRequest.clientIp header and returns per-IP event counts and invalid rows.
func Load(path string) (map[string]int, int, error) {
	counts, _, bad, err := LoadTimed(path)
	return counts, bad, err
}

// LoadTimed is Load plus the timestamped events of a CSV with a timestamp or
// @timestamp column. Events is nil when the file has no such column. A row
// with that column present but an unparsable time counts as invalid.
func LoadTimed(path string) (map[string]int, []Event, int, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, 0, e
	}
	defer f.Close()
	out := map[string]int{}
	var events []Event
	bad := 0
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1
		h, e := r.Read()
		if e != nil {
			return nil, nil, 0, e
		}
		col, tcol := -1, -1
		for i, v := range h {
			v = strings.TrimPrefix(strings.TrimSpace(v), "\ufeff")
			if col < 0 && (strings.EqualFold(v, "ip") || strings.EqualFold(v, "clientIp") || strings.EqualFold(v, "httpRequest.clientIp")) {
				col = i
			}
			if tcol < 0 && (strings.EqualFold(v, "timestamp") || strings.EqualFold(v, "@timestamp")) {
				tcol = i
			}
		}
		if col < 0 {
			return nil, nil, 0, errors.New("CSV requires ip/clientIp/httpRequest.clientIp header")
		}
		if tcol >= 0 {
			events = []Event{}
		}
		for {
			row, e := r.Read()
			if e == io.EOF {
				break
			}
			if e != nil {
				return nil, nil, 0, e
			}
			if col >= len(row) || (tcol >= 0 && tcol >= len(row)) {
				bad++
				continue
			}
			ip, e := ipinfo.ParseIP(row[col])
			if e != nil {
				bad++
				continue
			}
			if tcol >= 0 {
				t, e := ParseTime(row[tcol])
				if e != nil {
					bad++
					continue
				}
				events = append(events, Event{IP: ip, T: t})
			}
			out[ip]++
		}
	} else {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			ip, e := ipinfo.ParseIP(strings.TrimPrefix(scanner.Text(), "\ufeff"))
			if e != nil {
				bad++
				continue
			}
			out[ip]++
		}
		if e := scanner.Err(); e != nil {
			return nil, nil, 0, e
		}
	}
	return out, events, bad, nil
}

// ParseTime accepts RFC 3339, CloudWatch Logs Insights "2006-01-02
// 15:04:05.000" (UTC), or Unix epoch in seconds (10 digits) or
// milliseconds (13 digits), as in the AWS WAF timestamp field.
func ParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch len(s) {
		case 10:
			return time.Unix(n, 0).UTC(), nil
		case 13:
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Time{}, errors.New("epoch must have 10 or 13 digits")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("unsupported timestamp")
}
