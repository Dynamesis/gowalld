package cli

import (
	"testing"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

func TestEditKeepsWhatIsNotPassed(t *testing.T) {
	old := firewall.Rule{ID: "x", Action: firewall.Deny, Direction: firewall.In, Port: "6379", Protocol: firewall.TCP, Zone: "public"}
	if err := editCmd.Flags().Set("from", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	got, err := applyEdit(editCmd, old)
	if err != nil {
		t.Fatal(err)
	}
	want := old
	want.ID, want.Source = "", "10.0.0.1"
	if got != want {
		t.Errorf("applyEdit() = %+v, want %+v", got, want)
	}
}
