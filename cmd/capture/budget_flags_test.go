package capture

import (
	"context"
	"testing"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/urfave/cli/v3"
)

func TestLocalLossAdmission(t *testing.T) {
	budgets := []string{"--max-retained-reassembly-bytes=4096", "--max-retained-tcp-bytes=4096", "--max-retained-tcp-state-bytes=4096"}
	for _, tc := range []struct {
		args                    []string
		page, payload, complete bool
		ok                      bool
	}{
		{[]string{"--iface", "en0"}, true, true, false, true},
		{[]string{"--read", "fixture.pcap"}, true, true, true, true},
		{[]string{"--iface", "en0"}, false, false, true, false},
		{[]string{"--iface", "en0", "--incremental-http"}, true, false, false, false},
		{[]string{"--iface", "en0", "--max-retained-reassembly-bytes=0"}, true, false, false, false},
		{[]string{"--iface", "en0", "--max-retained-tcp-bytes=0"}, false, true, false, false},
		{[]string{"--service"}, true, false, false, false},
		{nil, false, true, false, false},
	} {
		command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
			setFlagsFromContext(c)
			if err := validateLocalLoss(tc.page, tc.payload, tc.complete); (err == nil) != tc.ok {
				t.Errorf("%v page=%t payload=%t completion=%t: %v", tc.args, tc.page, tc.payload, tc.complete, err)
			}
			return nil
		}}
		if err := command.Run(context.Background(), append(append([]string{"capture"}, budgets...), tc.args...)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCaptureBudgetFlagResolution(t *testing.T) {
	for _, tc := range []struct {
		env  string
		args []string
		want int64
	}{
		{"", nil, defaults.MaxRetainedTCPBytes},
		{"12345", nil, 12345},
		{"12345", []string{"--max-retained-tcp-bytes=0"}, 0},
		{"invalid", []string{"--max-retained-tcp-bytes=17"}, 17},
	} {
		t.Run(tc.env+"/flag", func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("NC_MAX_RETAINED_TCP_BYTES", tc.env)
			}
			command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
				if got := c.Int64("max-retained-tcp-bytes"); got != tc.want {
					t.Fatal("resolved TCP budget", got, tc.want)
				}
				return nil
			}}
			if err := command.Run(context.Background(), append([]string{"capture"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
