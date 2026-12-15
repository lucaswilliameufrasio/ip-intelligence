package report

import "testing"

func TestGrouping(t *testing.T) {
	m := map[string]*Counts{}
	Add(m, "", 3, 4)
	if m["unknown"].AttackEvents != 3 || m["unknown"].ControlIPs != 1 {
		t.Fatal(m)
	}
}
