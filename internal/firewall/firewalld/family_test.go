package firewalld

import (
	"strings"
	"testing"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

// A deny with no address must cover IPv4 and IPv6, so it names no family.
func TestDenyWithoutAddressCoversBothFamilies(t *testing.T) {
	for _, action := range []firewall.Action{firewall.Deny, firewall.Reject} {
		args, err := buildMutationArgs(firewall.Rule{Action: action, Port: "23"}, "public", "add")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(args, " "); strings.Contains(got, "family=") {
			t.Errorf("%s = %q, want no family", action, got)
		}
	}
}

// Rules written by older releases are ipv4-only. Removing one must name the
// same family, or firewalld reports success and removes nothing.
func TestExistingIPv4RuleIsRemovedAsWritten(t *testing.T) {
	line := `rule family="ipv4" port port="23" protocol="tcp" drop`
	old := parseListAll("  rich rules: \n\t"+line+"\n", "public", true).Rules[0]
	args, err := buildMutationArgs(old, "public", "remove")
	if err != nil {
		t.Fatal(err)
	}
	if want := "--zone=public --remove-rich-rule=" + line; strings.Join(args, " ") != want {
		t.Errorf("args = %q, want %q", strings.Join(args, " "), want)
	}
	both := parseListAll("\trule port port=\"23\" protocol=\"tcp\" drop\n", "public", true).Rules[0]
	if old.ID == both.ID {
		t.Error("ipv4-only and dual-stack rules need different IDs")
	}
}

// With an address, the family follows the address, so editing the source of a
// parsed rule can't leave a stale family behind.
func TestFamilyIsNotKeptForAddressRules(t *testing.T) {
	r := parseListAll("\trule family=\"ipv4\" source address=\"10.0.0.1\" port port=\"23\" protocol=\"tcp\" drop\n", "public", true).Rules[0]
	if r.Family != "" {
		t.Errorf("Family = %q, want empty", r.Family)
	}
}
