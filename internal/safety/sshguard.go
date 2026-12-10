// Package safety guards against a gowalld command cutting off the very SSH
// session used to run it — the classic "locked myself out of the box"
// firewall mistake.
package safety

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

// Session is the SSH connection gowalld itself is running under.
type Session struct {
	ClientIP   string
	ServerPort string
}

// SessionInspector finds the current SSH session, if any. It's an interface
// so tests can supply a fixed session instead of depending on real
// environment/process state.
type SessionInspector interface {
	CurrentSession(ctx context.Context) (*Session, bool)
}

// EnvInspector reads the SSH_CONNECTION environment variable that sshd sets
// for every session ("client_ip client_port server_ip server_port"). sudo
// strips it by default, so it falls back to the environment of ancestor
// processes (readable because gowalld runs as root). This is best-effort: it
// misses cases like a screen/tmux session detached from the original login.
type EnvInspector struct {
	ProcRoot  string // default "/proc"
	ParentPID int    // default os.Getppid()
}

func (e EnvInspector) CurrentSession(_ context.Context) (*Session, bool) {
	raw := os.Getenv("SSH_CONNECTION")
	if raw == "" {
		raw = e.ancestorSSHConnection()
	}
	fields := strings.Fields(raw)
	if len(fields) != 4 {
		return nil, false
	}
	return &Session{ClientIP: fields[0], ServerPort: fields[3]}, true
}

func (e EnvInspector) ancestorSSHConnection() string {
	root, pid := e.ProcRoot, e.ParentPID
	if root == "" {
		root = "/proc"
	}
	if pid == 0 {
		pid = os.Getppid()
	}
	for pid > 1 {
		dir := filepath.Join(root, strconv.Itoa(pid))
		environ, _ := os.ReadFile(filepath.Join(dir, "environ"))
		for _, kv := range strings.Split(string(environ), "\x00") {
			if v, ok := strings.CutPrefix(kv, "SSH_CONNECTION="); ok {
				return v
			}
		}
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			return ""
		}
		// "pid (comm) state ppid ...": comm may itself contain ")" or spaces.
		f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
		if len(f) < 2 {
			return ""
		}
		pid, _ = strconv.Atoi(f[1])
	}
	return ""
}

// WouldLockout reports whether, given the resulting rule set and default
// incoming policy, sess's connection would no longer be permitted. denyFirst
// is firewalld's evaluation order (any matching drop/reject beats an accept);
// otherwise the first matching rule wins, as in ufw. It is a heuristic: of the
// named services only SSH's own can be resolved to a port, so other names are
// treated as NOT covering the session — biasing toward false-positive
// warnings rather than a missed lockout.
func WouldLockout(sess *Session, defaultIn firewall.Action, rules []firewall.Rule, denyFirst bool) bool {
	if sess == nil {
		return false
	}
	allowed, matched := false, false
	for _, r := range rules {
		if !Covers(sess, r) {
			continue
		}
		if r.Action != firewall.Allow {
			if denyFirst || !matched {
				return true
			}
			continue
		}
		allowed, matched = true, true
	}
	return !allowed && defaultIn != firewall.Allow
}

// Covers reports whether inbound rule r applies to sess's connection.
func Covers(sess *Session, r firewall.Rule) bool {
	return sess != nil &&
		r.Direction != firewall.Out &&
		r.Protocol != firewall.UDP &&
		portCoversSession(r, sess.ServerPort) &&
		firewall.SourceContains(r.Source, sess.ClientIP)
}

func portCoversSession(r firewall.Rule, serverPort string) bool {
	if r.Port != "" {
		port, err := strconv.Atoi(serverPort)
		return err == nil && firewall.PortContains(r.Port, port)
	}
	switch strings.ToLower(r.ServiceName) {
	case "": // no port or service: unrestricted by port
		return true
	case "ssh", "openssh": // firewalld service / ufw app profile
		return serverPort == "22"
	}
	return false
}
