package mcp

import (
	"context"
	"os"
	"testing"

	"github.com/dreadl0ck/netcap/internal/dpi"
	"github.com/urfave/cli/v3"
)

func TestDPIStartupFlag(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		args      []string
		want      bool
	}{
		{"build default", "", nil, dpi.HasDPISupport()},
		{"environment opt out", "false", nil, false},
		{"flag overrides environment", "true", []string{"--dpi=false"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NC_DPI", tc.env)
			if tc.env == "" {
				if err := os.Unsetenv("NC_DPI"); err != nil {
					t.Fatal(err)
				}
			}
			cmd := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
				if got := c.Bool("dpi"); got != tc.want {
					t.Fatalf("dpi = %t, want %t", got, tc.want)
				}
				return nil
			}}
			if err := cmd.Run(t.Context(), append([]string{"mcp"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCaptureRuntimeConfig(t *testing.T) {
	command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
		rc, err := captureRuntimeConfig(c)
		if err != nil {
			return err
		}
		if !rc.RetainPackets || rc.PacketRetentionBytes != 128<<20 || rc.PacketSegmentBytes != 16<<20 || rc.MaxRetainedTCPBytes != 8<<20 || !rc.CaptureEvidence || !rc.FlowExports || !rc.Behavior.Enabled || rc.Behavior.MaxFacts != 500 || !rc.Features["dns-resolution-context"] {
			t.Fatalf("lost startup settings: %+v", rc)
		}
		if rc.OperatorBindingsFile == nil || *rc.OperatorBindingsFile != "/private/operator-bindings.json" || rc.OperatorNetwork == nil || !*rc.OperatorNetwork {
			t.Fatal("startup operator/network enrollment was not passed to backend")
		}
		return nil
	}}
	if err := command.Run(context.Background(), []string{"mcp", "--retain-packets", "--packet-retention-mb=128", "--packet-segment-mb=16", "--max-retained-tcp-mb=8", "--behavior", "--behavior-max-facts=500", "--dns-resolution-context", "--operator-bindings=/private/operator-bindings.json", "--allow-fetch"}); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureRuntimeRejectsInvalidBounds(t *testing.T) {
	for _, args := range [][]string{{"--packet-segment-mb=0"}, {"--packet-retention-mb=16385"}, {"--packet-segment-mb=64", "--packet-retention-mb=32"}, {"--max-retained-tcp-mb=-1"}, {"--max-retained-tcp-bytes=-1"}, {"--max-retained-tcp-mb=8796093022208"}, {"--max-retained-tcp-mb=1", "--max-retained-tcp-bytes=1"}, {"--behavior", "--behavior-max-facts=0"}} {
		command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error { _, err := captureRuntimeConfig(c); return err }}
		if err := command.Run(context.Background(), append([]string{"mcp"}, args...)); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestCaptureBudgetPrecedenceAndZero(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  string
		args []string
		want int64
	}{
		{"default", "", nil, 1 << 30}, // E8: bounded by default (defaults.MaxRetainedTCPBytes)
		{"environment-bytes", "12345", nil, 12345},
		{"unlimited-environment", "0", nil, 0},
		{"explicit-zero", "12345", []string{"--max-retained-tcp-mb=0"}, 0},
		{"mib-flag", "invalid", []string{"--max-retained-tcp-mb=2"}, 2 << 20},
		{"byte-flag", "12345", []string{"--max-retained-tcp-bytes=17"}, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("NC_MAX_RETAINED_TCP_BYTES", tc.env)
			}
			command := &cli.Command{Flags: GetFlags(), Action: func(_ context.Context, c *cli.Command) error {
				rc, err := captureRuntimeConfig(c)
				if err == nil && rc.MaxRetainedTCPBytes != tc.want {
					t.Fatalf("budget = %d, want %d", rc.MaxRetainedTCPBytes, tc.want)
				}
				return err
			}}
			if err := command.Run(context.Background(), append([]string{"mcp"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
