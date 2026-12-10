package ufw

import (
	"context"
	"testing"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall"
)

func TestInspect(t *testing.T) {
	mock := gexec.NewMock()
	mock.Expect(binary, []string{"status", "verbose"}, "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", nil)
	mock.Expect(binary, []string{"status", "numbered"}, `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] OpenSSH                    ALLOW IN    Anywhere
[ 2] 6379/tcp                   LIMIT IN    10.0.0.5
`, nil)
	mock.Expect(binary, []string{"app", "info", "OpenSSH"}, "Profile: OpenSSH\nTitle: x\n\nPort:\n  22/tcp\n", nil)

	in, err := New(mock).Inspect(context.Background(), "", "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.DenyFirst || in.Default != firewall.Deny || len(in.Rules) != 2 {
		t.Fatalf("inspection = %+v", in)
	}
	if r := in.Rules[0]; r.Port != "22" || r.Protocol != firewall.TCP {
		t.Errorf("app profile = %+v", r)
	}
	// LIMIT lets traffic through (rate limited); it is not a deny.
	if r := in.Rules[1]; r.Action != firewall.Allow {
		t.Errorf("limit rule = %+v", r)
	}
}
