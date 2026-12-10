package firewall

import (
	"strings"
	"testing"
)

func TestParseSources(t *testing.T) {
	cases := []struct {
		in      string
		want    string // joined with "|"
		wantErr bool
	}{
		{in: "", want: ""},
		{in: "any", want: ""},
		{in: "10.0.0.1", want: "10.0.0.1"},
		{in: "10.0.0.1, 10.0.0.0/24,2001:db8::1,", want: "10.0.0.1|10.0.0.0/24|2001:db8::1"},
		{in: "10.0.0.1,10.0.0.1", want: "10.0.0.1"},
		{in: "10.0.0.1,nope", wantErr: true},
		{in: "10.0.0.1,any", wantErr: true},
		{in: ",", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ParseSources(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseSources(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && strings.Join(got, "|") != tc.want {
			t.Errorf("ParseSources(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
