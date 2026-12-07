package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits for the employee details typed into the installer (docs/PROTOCOL.md 2.1).
const (
	EmployeeNameMax = 100
	EmployeeIDMax   = 64
)

// Employee is the person a computer belongs to, as typed into the installer.
// Both parts are optional; an empty string means "not given".
type Employee struct {
	Name string
	ID   string
}

// CleanEmployee trims both values and checks them: at most EmployeeNameMax and
// EmployeeIDMax characters, valid UTF-8, no control characters and no double
// quote (installers pass these values on quoted command lines).
func CleanEmployee(name, id string) (Employee, error) {
	n, err := cleanEmployeeField("employee name", name, EmployeeNameMax)
	if err != nil {
		return Employee{}, err
	}
	i, err := cleanEmployeeField("employee ID", id, EmployeeIDMax)
	if err != nil {
		return Employee{}, err
	}
	return Employee{Name: n, ID: i}, nil
}

func cleanEmployeeField(what, v string, max int) (string, error) {
	v = strings.TrimSpace(v)
	if !utf8.ValidString(v) {
		return "", fmt.Errorf("%s is not valid text", what)
	}
	if utf8.RuneCountInString(v) > max {
		return "", fmt.Errorf("%s is longer than %d characters", what, max)
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '"' {
			return "", errors.New(what + " must not contain double quotes or control characters")
		}
	}
	return v, nil
}
