package service

import (
	"context"
	"testing"

	"github.com/Dynamesis/gowalld/internal/firewall"
	"github.com/Dynamesis/gowalld/internal/safety"
)

// fakeFirewall is a minimal in-memory firewall.Firewall for exercising
// Service orchestration (confirm/lockout-guard wiring) without a real
// backend or subprocess.
type fakeFirewall struct {
	status  firewall.Status
	rules   []firewall.Rule
	deleted []firewall.RuleRef
	added   []firewall.Rule
	edited  []firewall.Rule
	backend firewall.BackendType
}

func (f *fakeFirewall) Backend() firewall.BackendType {
	if f.backend != "" {
		return f.backend
	}
	return firewall.UFW
}
func (f *fakeFirewall) Status(context.Context) (*firewall.Status, error) {
	s := f.status
	return &s, nil
}
func (f *fakeFirewall) ListRules(context.Context, firewall.ListOptions) ([]firewall.Rule, error) {
	return f.rules, nil
}
func (f *fakeFirewall) AddRule(_ context.Context, r firewall.Rule) error {
	f.added = append(f.added, r)
	return nil
}
func (f *fakeFirewall) DeleteRule(_ context.Context, ref firewall.RuleRef) error {
	f.deleted = append(f.deleted, ref)
	return nil
}
func (f *fakeFirewall) EditRule(_ context.Context, _ firewall.RuleRef, r firewall.Rule) error {
	f.edited = append(f.edited, r)
	return nil
}
func (f *fakeFirewall) Reload(context.Context) error { return nil }
func (f *fakeFirewall) Snapshot(context.Context) (*firewall.Snapshot, error) {
	return &firewall.Snapshot{Rules: f.rules}, nil
}
func (f *fakeFirewall) Restore(context.Context, *firewall.Snapshot, firewall.RestoreOptions) (*firewall.RestorePlan, error) {
	return nil, nil
}

type testInspector struct {
	ip, port string
}

func (t testInspector) CurrentSession(context.Context) (*safety.Session, bool) {
	return &safety.Session{ClientIP: t.ip, ServerPort: t.port}, true
}

type denyConfirmer struct{}

func (denyConfirmer) Confirm(context.Context, RiskLevel, string) (bool, error) { return false, nil }

func TestDeleteRuleBlockedByLockoutGuard(t *testing.T) {
	fw := &fakeFirewall{
		status: firewall.Status{DefaultIn: firewall.Deny},
		rules: []firewall.Rule{
			{ID: "ssh-rule", Action: firewall.Allow, Direction: firewall.In, Port: "22"},
		},
	}
	svc := New(fw, AutoConfirmer{}, testInspector{ip: "203.0.113.5", port: "22"}, Options{})

	err := svc.DeleteRule(context.Background(), firewall.RuleRef{ID: "ssh-rule"})
	if err != ErrLockoutRisk {
		t.Fatalf("err = %v, want ErrLockoutRisk", err)
	}
	if len(fw.deleted) != 0 {
		t.Error("DeleteRule should not have reached the backend")
	}
}

func TestDeleteRuleForceLockoutRiskProceeds(t *testing.T) {
	fw := &fakeFirewall{
		status: firewall.Status{DefaultIn: firewall.Deny},
		rules: []firewall.Rule{
			{ID: "ssh-rule", Action: firewall.Allow, Direction: firewall.In, Port: "22"},
		},
	}
	svc := New(fw, AutoConfirmer{}, testInspector{ip: "203.0.113.5", port: "22"}, Options{ForceLockoutRisk: true})

	if err := svc.DeleteRule(context.Background(), firewall.RuleRef{ID: "ssh-rule"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(fw.deleted) != 1 {
		t.Error("expected DeleteRule to reach the backend")
	}
}

func TestDeleteRuleNotFound(t *testing.T) {
	fw := &fakeFirewall{}
	svc := New(fw, AutoConfirmer{}, nil, Options{})
	err := svc.DeleteRule(context.Background(), firewall.RuleRef{ID: "missing"})
	if err != firewall.ErrRuleNotFound {
		t.Fatalf("err = %v, want ErrRuleNotFound", err)
	}
}

func TestAddRuleDeclinedConfirmation(t *testing.T) {
	fw := &fakeFirewall{}
	svc := New(fw, denyConfirmer{}, nil, Options{})
	err := svc.AddRule(context.Background(), firewall.Rule{Action: firewall.Allow, Port: "8080"})
	if err != ErrCancelled {
		t.Fatalf("err = %v, want ErrCancelled", err)
	}
	if len(fw.added) != 0 {
		t.Error("AddRule should not have reached the backend")
	}
}

func TestAddRuleLockoutGuard(t *testing.T) {
	cases := []struct {
		name    string
		backend firewall.BackendType
		rule    firewall.Rule
		blocked bool
	}{
		{"deny ssh port", firewall.Firewalld, firewall.Rule{Action: firewall.Deny, Port: "22"}, true},
		{"reject ssh service", firewall.Firewalld, firewall.Rule{Action: firewall.Reject, ServiceName: "ssh"}, true},
		{"deny other port", firewall.Firewalld, firewall.Rule{Action: firewall.Deny, Port: "8081"}, false},
		{"deny other source", firewall.Firewalld, firewall.Rule{Action: firewall.Deny, Port: "22", Source: "10.0.0.0/8"}, false},
		{"allow", firewall.Firewalld, firewall.Rule{Action: firewall.Allow, Port: "22"}, false},
		{"ufw appends after the allow", firewall.UFW, firewall.Rule{Action: firewall.Deny, Port: "22"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeFirewall{
				backend: tc.backend,
				status:  firewall.Status{DefaultIn: firewall.Deny},
				rules:   []firewall.Rule{{Action: firewall.Allow, ServiceName: "ssh"}},
			}
			svc := New(fw, AutoConfirmer{}, testInspector{ip: "203.0.113.5", port: "22"}, Options{})
			err := svc.AddRule(context.Background(), tc.rule)
			if tc.blocked && (err != ErrLockoutRisk || len(fw.added) != 0) {
				t.Fatalf("err = %v, added = %d, want blocked", err, len(fw.added))
			}
			if !tc.blocked && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestDeleteRuleByIndexPassesIDToBackend(t *testing.T) {
	fw := &fakeFirewall{rules: []firewall.Rule{{ID: "a"}, {ID: "b"}}}
	svc := New(fw, AutoConfirmer{}, nil, Options{})
	if err := svc.DeleteRule(context.Background(), firewall.RuleRef{Index: 2}); err != nil {
		t.Fatal(err)
	}
	if len(fw.deleted) != 1 || fw.deleted[0].ID != "b" {
		t.Fatalf("deleted = %+v, want ID b", fw.deleted)
	}
}

func TestDryRunDoesNotPrompt(t *testing.T) {
	fw := &fakeFirewall{rules: []firewall.Rule{{ID: "a"}}}
	svc := New(fw, denyConfirmer{}, nil, Options{DryRun: true})
	if err := svc.DeleteRule(context.Background(), firewall.RuleRef{ID: "a"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAddRuleOneRulePerSource(t *testing.T) {
	fw := &fakeFirewall{}
	svc := New(fw, AutoConfirmer{}, nil, Options{})
	if err := svc.AddRule(context.Background(), firewall.Rule{Action: firewall.Allow, Port: "6379", Source: "10.0.0.1,10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if len(fw.added) != 2 || fw.added[0].Source != "10.0.0.1" || fw.added[1].Source != "10.0.0.2" {
		t.Fatalf("added = %+v", fw.added)
	}
}

// A bad address must be rejected before anything changes: edit deletes first.
func TestBadSourceChangesNothing(t *testing.T) {
	fw := &fakeFirewall{rules: []firewall.Rule{{ID: "a"}}}
	svc := New(fw, AutoConfirmer{}, nil, Options{})
	rule := firewall.Rule{Action: firewall.Allow, Port: "6379", Source: "10.0.0.1,10.0.0."}
	if err := svc.AddRule(context.Background(), rule); err == nil {
		t.Fatal("AddRule: want error")
	}
	if err := svc.EditRule(context.Background(), firewall.RuleRef{ID: "a"}, rule); err == nil {
		t.Fatal("EditRule: want error")
	}
	if len(fw.added) != 0 || len(fw.edited) != 0 {
		t.Fatalf("added = %+v, edited = %+v", fw.added, fw.edited)
	}
}

func TestEditRuleWithSeveralSources(t *testing.T) {
	fw := &fakeFirewall{rules: []firewall.Rule{{ID: "a"}}}
	svc := New(fw, AutoConfirmer{}, nil, Options{})
	err := svc.EditRule(context.Background(), firewall.RuleRef{ID: "a"}, firewall.Rule{Action: firewall.Allow, Port: "6379", Source: "10.0.0.1,10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fw.edited) != 1 || fw.edited[0].Source != "10.0.0.1" || len(fw.added) != 1 || fw.added[0].Source != "10.0.0.2" {
		t.Fatalf("edited = %+v, added = %+v", fw.edited, fw.added)
	}
}
