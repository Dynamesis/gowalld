package service

import (
	"context"
	"testing"

	"github.com/Dynamesis/gowalld/internal/firewall"
)

type inspectFW struct{ firewall.Firewall }

func (inspectFW) Inspect(context.Context, string, string) (firewall.Inspection, error) {
	return firewall.Inspection{
		Active:  true,
		Default: firewall.Reject,
		Rules:   []firewall.Rule{{Action: firewall.Allow, Port: "6379", Protocol: firewall.TCP, Source: "203.0.113.5"}},
	}, nil
}

func TestCheck(t *testing.T) {
	svc := New(inspectFW{}, AutoConfirmer{}, nil, Options{})

	got, err := svc.Check(context.Background(), "", "6379", "203.0.113.5, 203.0.113.9,127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	want := []firewall.Action{firewall.Allow, firewall.Reject, firewall.Allow}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, r := range got {
		if r.Action != want[i] || r.Port != 6379 || r.Protocol != firewall.TCP {
			t.Errorf("result %d = %+v, want %s", i, r, want[i])
		}
	}

	for _, bad := range [][2]string{{"ssh", "203.0.113.5"}, {"1-9", "203.0.113.5"}, {"70000", "203.0.113.5"}, {"22", ""}, {"22", "10.0.0.0/8"}} {
		if _, err := svc.Check(context.Background(), "", bad[0], bad[1]); err == nil {
			t.Errorf("Check(%q, %q) accepted", bad[0], bad[1])
		}
	}
}
