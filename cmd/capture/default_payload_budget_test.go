package capture

import (
	"context"
	"testing"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/urfave/cli/v3"
)

// E8: the TCP reader payload budget is bounded by default, and the implicit
// default never aborts a capture.
func TestDefaultPayloadBudgetPolicy(t *testing.T) {
	if defaults.MaxRetainedTCPBytes != 1<<30 {
		t.Fatalf("default TCP payload budget %d", defaults.MaxRetainedTCPBytes)
	}
	for _, tc := range []struct {
		env    string
		args   []string
		budget int64
		loss   bool
	}{
		{"", []string{"--read", "fixture.pcap"}, 1 << 30, true},
		{"", []string{"--iface", "en0"}, 1 << 30, true},
		{"", []string{"--read", "fixture.pcap", "--incremental-http"}, 0, false},
		{"", []string{"--read", "fixture.pcap", "--max-retained-tcp-bytes=4096"}, 4096, false},
		{"", []string{"--read", "fixture.pcap", "--max-retained-tcp-bytes=4096", "--local-retained-payload-loss"}, 4096, true},
		{"", []string{"--read", "fixture.pcap", "--max-retained-tcp-bytes=0"}, 0, false},
		{"", []string{"--read", "fixture.pcap", "--local-retained-payload-loss=false"}, 1 << 30, false},
		{"8192", []string{"--read", "fixture.pcap"}, 8192, false},
		{"", []string{"--service"}, 1 << 30, false},
	} {
		t.Run(tc.env+"/"+join(tc.args), func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("NC_MAX_RETAINED_TCP_BYTES", tc.env)
			}
			command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
				setFlagsFromContext(c)
				loss := defaultPayloadBudgetPolicy(c.IsSet("max-retained-tcp-bytes"), c.IsSet("local-retained-payload-loss"), c.Bool("local-retained-payload-loss"))
				if flagMaxRetainedTCPBytes != tc.budget || loss != tc.loss {
					t.Fatalf("budget=%d loss=%t, want %d %t", flagMaxRetainedTCPBytes, loss, tc.budget, tc.loss)
				}
				if err := validateLocalLoss(false, loss, false); err != nil {
					t.Fatal(err)
				}
				return nil
			}}
			if err := command.Run(context.Background(), append([]string{"capture"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func join(args []string) string {
	s := ""
	for _, a := range args {
		s += a + " "
	}
	return s
}
