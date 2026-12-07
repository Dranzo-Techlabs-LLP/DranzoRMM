package agentcore_test

import (
	"os"
	"strings"
	"testing"

	"github.com/dranzo/dranzormm/agent/internal/config"
	"github.com/dranzo/dranzormm/agent/internal/testserver"
)

// The employee details typed into the installer travel with the enrollment,
// stay out of the log, and survive the token being erased from bootstrap.json.
func TestEnrollSendsEmployeeFromBootstrap(t *testing.T) {
	srv, err := testserver.New(testserver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	paths := prepare(t, srv, srv.URL)
	if err := config.SaveBootstrap(paths, &config.Bootstrap{ServerURL: srv.URL, Token: srv.Token, EmployeeName: "Asha Menon", EmployeeID: "WHC-0042"}); err != nil {
		t.Fatal(err)
	}
	h := start(t, srv, paths, nil)
	h.awaitOnline()

	got := srv.LastEnroll()
	if got.EmployeeName != "Asha Menon" || got.EmployeeID != "WHC-0042" {
		t.Fatalf("enroll request employee = %q / %q", got.EmployeeName, got.EmployeeID)
	}
	if strings.Contains(h.logs.String(), "Asha") || strings.Contains(h.logs.String(), "WHC-0042") {
		t.Fatal("employee details reached the agent log")
	}
	raw, err := os.ReadFile(paths.BootstrapFile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "dz_enroll_") {
		t.Fatal("token not erased")
	}
}

// Without employee details nothing is sent (omitempty), as with older agents.
func TestEnrollWithoutEmployee(t *testing.T) {
	srv, err := testserver.New(testserver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := start(t, srv, prepare(t, srv, srv.URL), nil)
	h.awaitOnline()
	if got := srv.LastEnroll(); got.EmployeeName != "" || got.EmployeeID != "" {
		t.Fatalf("unexpected employee %q / %q", got.EmployeeName, got.EmployeeID)
	}
}
