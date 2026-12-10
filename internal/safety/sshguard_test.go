package safety

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/aburaihan-dev/gowalld/internal/firewall"
)

func TestWouldLockout(t *testing.T) {
	sess := &Session{ClientIP: "203.0.113.5", ServerPort: "22"}

	cases := []struct {
		name      string
		rules     []firewall.Rule
		defaultIn firewall.Action
		want      bool
	}{
		{
			name:      "no rules, default deny -> locked out",
			rules:     nil,
			defaultIn: firewall.Deny,
			want:      true,
		},
		{
			name:      "no rules, default allow -> safe",
			rules:     nil,
			defaultIn: firewall.Allow,
			want:      false,
		},
		{
			name: "allow 22 from any -> safe",
			rules: []firewall.Rule{
				{Action: firewall.Allow, Direction: firewall.In, Port: "22"},
			},
			defaultIn: firewall.Deny,
			want:      false,
		},
		{
			name: "allow 22 from unrelated CIDR -> locked out",
			rules: []firewall.Rule{
				{Action: firewall.Allow, Direction: firewall.In, Port: "22", Source: "10.0.0.0/8"},
			},
			defaultIn: firewall.Deny,
			want:      true,
		},
		{
			name: "allow 22 from matching CIDR -> safe",
			rules: []firewall.Rule{
				{Action: firewall.Allow, Direction: firewall.In, Port: "22", Source: "203.0.113.0/24"},
			},
			defaultIn: firewall.Deny,
			want:      false,
		},
		{
			name: "allow 80 only -> locked out",
			rules: []firewall.Rule{
				{Action: firewall.Allow, Direction: firewall.In, Port: "80"},
			},
			defaultIn: firewall.Deny,
			want:      true,
		},
		{
			name: "allow range covering 22 -> safe",
			rules: []firewall.Rule{
				{Action: firewall.Allow, Direction: firewall.In, Port: "20-25"},
			},
			defaultIn: firewall.Deny,
			want:      false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := WouldLockout(sess, tc.defaultIn, tc.rules, false)
			if got != tc.want {
				t.Errorf("WouldLockout() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWouldLockoutNilSession(t *testing.T) {
	if WouldLockout(nil, firewall.Deny, nil, false) {
		t.Error("nil session should never report lockout risk")
	}
}

func TestWouldLockoutRuleOrderAndServices(t *testing.T) {
	sess := &Session{ClientIP: "203.0.113.5", ServerPort: "22"}
	allow := firewall.Rule{Action: firewall.Allow, Port: "22"}
	deny := firewall.Rule{Action: firewall.Deny, Port: "22"}
	udpDeny := firewall.Rule{Action: firewall.Deny, Port: "22", Protocol: firewall.UDP}

	cases := []struct {
		name      string
		rules     []firewall.Rule
		denyFirst bool
		want      bool
	}{
		{"firewalld: drop beats accept", []firewall.Rule{allow, deny}, true, true},
		{"ufw: earlier allow wins", []firewall.Rule{allow, deny}, false, false},
		{"ufw: earlier deny wins", []firewall.Rule{deny, allow}, false, true},
		{"udp deny does not touch ssh", []firewall.Rule{allow, udpDeny}, true, false},
		{"firewalld ssh service", []firewall.Rule{{Action: firewall.Allow, ServiceName: "ssh"}}, true, false},
		{"ufw OpenSSH profile", []firewall.Rule{{Action: firewall.Allow, ServiceName: "OpenSSH"}}, false, false},
		{"unrelated service deny", []firewall.Rule{allow, {Action: firewall.Reject, ServiceName: "https"}}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := WouldLockout(sess, firewall.Deny, tc.rules, tc.denyFirst); got != tc.want {
				t.Errorf("WouldLockout() = %v, want %v", got, tc.want)
			}
		})
	}
}

// sudo drops SSH_CONNECTION from the environment, so the inspector has to
// find it on an ancestor process.
func TestEnvInspectorFindsSessionOnAncestorProcess(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "")
	root := t.TempDir()
	proc := func(pid, ppid int, environ string) {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(pid) + " (a (b) c) S " + strconv.Itoa(ppid) + " 0 0"
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(environ), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	proc(300, 200, "USER=root\x00")
	proc(200, 1, "A=1\x00SSH_CONNECTION=203.0.113.5 50000 10.0.0.5 22\x00")

	sess, ok := EnvInspector{ProcRoot: root, ParentPID: 300}.CurrentSession(context.Background())
	if !ok || sess.ClientIP != "203.0.113.5" || sess.ServerPort != "22" {
		t.Fatalf("CurrentSession() = %+v, %v", sess, ok)
	}
}
