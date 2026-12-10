package tui

import (
	"testing"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall/firewalld"
	"github.com/Dynamesis/gowalld/internal/service"
)

func TestAsksToReloadAfterChange(t *testing.T) {
	svc := service.New(firewalld.New(gexec.NewMock()), service.AutoConfirmer{}, nil, service.Options{})

	m, _ := New(nil, svc, false).Update(actionDoneMsg{verb: "add"})
	if got := m.(Model).state; got != viewConfirmReload {
		t.Fatalf("state = %v, want viewConfirmReload", got)
	}
	if got := press(m, "n"); got.state != viewList {
		t.Errorf("after n state = %v, want viewList", got.state)
	}
	// The reload itself, and a dry run, must not ask.
	m, _ = New(nil, svc, false).Update(actionDoneMsg{verb: "reload"})
	if m.(Model).state != viewList {
		t.Error("asked again after reload")
	}
	m, _ = New(nil, svc, true).Update(actionDoneMsg{verb: "add"})
	if m.(Model).state != viewList {
		t.Error("asked during dry run")
	}
}
