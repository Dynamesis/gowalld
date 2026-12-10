package cli

import (
	"context"
	"testing"

	gexec "github.com/Dynamesis/gowalld/internal/exec"
	"github.com/Dynamesis/gowalld/internal/firewall/firewalld"
	"github.com/Dynamesis/gowalld/internal/firewall/ufw"
	"github.com/Dynamesis/gowalld/internal/service"
)

type answer bool

func (a answer) Confirm(context.Context, service.RiskLevel, string) (bool, error) {
	return bool(a), nil
}

func TestOfferReload(t *testing.T) {
	cases := []struct {
		name      string
		ufw       bool
		answer    answer
		yes, dry  bool
		wantCalls int
	}{
		{name: "accepted", answer: true, wantCalls: 1},
		{name: "declined is not an error", answer: false},
		{name: "--yes never reloads on its own", answer: true, yes: true},
		{name: "dry run", answer: true, dry: true},
		{name: "ufw", ufw: true, answer: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func(y, d bool) { flagYes, flagDryRun = y, d }(flagYes, flagDryRun)
			flagYes, flagDryRun = tc.yes, tc.dry
			mock := gexec.NewMock()
			mock.Expect("firewall-cmd", []string{"--reload"}, "success", nil)
			svc := service.New(firewalld.New(mock), tc.answer, nil, service.Options{})
			if tc.ufw {
				svc = service.New(ufw.New(mock), tc.answer, nil, service.Options{})
			}
			if err := offerReload(context.Background(), svc); err != nil {
				t.Fatal(err)
			}
			if len(mock.Calls) != tc.wantCalls {
				t.Errorf("calls = %+v, want %d", mock.Calls, tc.wantCalls)
			}
		})
	}
}
