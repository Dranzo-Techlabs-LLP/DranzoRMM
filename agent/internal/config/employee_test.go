package config

import (
	"strings"
	"testing"
)

func TestCleanEmployee(t *testing.T) {
	ok := []struct{ name, id, wantName, wantID string }{
		{"", "", "", ""},
		{"  Asha Menon ", " WHC-0042 ", "Asha Menon", "WHC-0042"},
		{"José Ñúñez", "", "José Ñúñez", ""},
		{"", "E/12.3_4", "", "E/12.3_4"},
		{strings.Repeat("a", EmployeeNameMax), strings.Repeat("1", EmployeeIDMax), strings.Repeat("a", EmployeeNameMax), strings.Repeat("1", EmployeeIDMax)},
		{strings.Repeat("é", EmployeeNameMax), "", strings.Repeat("é", EmployeeNameMax), ""}, // characters, not bytes
	}
	for _, c := range ok {
		e, err := CleanEmployee(c.name, c.id)
		if err != nil || e.Name != c.wantName || e.ID != c.wantID {
			t.Errorf("CleanEmployee(%q, %q) = %+v, %v", c.name, c.id, e, err)
		}
	}
	bad := []struct{ name, id string }{
		{strings.Repeat("a", EmployeeNameMax+1), ""},
		{"", strings.Repeat("1", EmployeeIDMax+1)},
		{`Asha" --server https://evil`, ""},
		{"Asha\nMenon", ""},
		{"", "12\t3"},
		{"\xff\xfe", ""},
	}
	for _, c := range bad {
		if _, err := CleanEmployee(c.name, c.id); err == nil {
			t.Errorf("CleanEmployee(%q, %q) accepted", c.name, c.id)
		}
	}
}
