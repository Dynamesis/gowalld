package firewalld

import (
	"context"
	"strings"
	"testing"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall"
)

func TestInspect(t *testing.T) {
	mock := gexec.NewMock()
	mock.Expect(binary, []string{"--state"}, "running\n", nil)
	mock.Expect(binary, []string{"--get-default-zone"}, "public\n", nil)
	mock.Expect(binary, []string{"--get-active-zones"}, "internal\n  sources: 10.0.0.0/8\npublic\n  interfaces: eth0\n", nil)
	mock.Expect(binary, []string{"--zone=internal", "--list-all"}, `internal (active)
  target: default
  services: ssh
  ports: 80/tcp
  rich rules:
	rule family="ipv4" source address="10.1.0.0/16" port port="6379" protocol="tcp" accept
	rule family="ipv4" source NOT address="10.1.0.0/16" port port="6379" protocol="tcp" drop
`, nil)
	mock.Expect(binary, []string{"--info-service=ssh"}, "ssh\n  ports: 22/tcp\n  destination: \n  includes: \n", nil)

	in, err := New(mock).Inspect(context.Background(), "", "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if in.Zone != "internal" || !in.Active || !in.DenyFirst || in.Default != firewall.Deny {
		t.Fatalf("inspection = %+v", in)
	}
	var got []string
	for _, r := range in.Rules {
		got = append(got, r.ServiceName+":"+r.Port+"/"+string(r.Protocol)+":"+r.Family)
	}
	if want := "ssh:22/tcp:|:80/tcp:|:6379/tcp:ipv4"; strings.Join(got, "|") != want {
		t.Errorf("rules = %q, want %q", strings.Join(got, "|"), want)
	}
	// A NOT rule can't be evaluated, and must not be read as "from anywhere".
	if len(in.Unchecked) != 1 || !strings.Contains(in.Unchecked[0], "NOT") {
		t.Errorf("unchecked = %q", in.Unchecked)
	}
}
