//go:build appstore

package webui

import (
	"context"
	"fmt"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/collector"
	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/utils"
)

// recordConnectionSnapshots waits for a running analysis. It cannot be
// interrupted, but a canceled call does not start.
func (s *Server) recordConnectionSnapshots(ctx context.Context, pass snapshotPass) error {
	s.inProcessCapture.Lock()
	defer s.inProcessCapture.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	decoder := config.DefaultConfig.Clone()
	decoder.Quiet, decoder.Source, decoder.Out = true, pass.input, pass.out
	decoder.IncludeDecoders, decoder.ConnectionV09Context = "Connection", pass.v09Context
	decoder.DefragIPv4, decoder.Checksum, decoder.NoOptCheck = defaults.DefragIPv4, defaults.Checksum, defaults.NoOptCheck
	decoder.ConnFlushInterval, decoder.ConnTimeOut = defaults.ConnFlushInterval, defaults.ConnTimeOut
	decoder.FileStorage = ""
	c := collector.New(collector.Config{
		ReleaseCaches:              true,
		DNSResolutionContext:       true,
		ConnectionSnapshotInterval: pass.interval,
		AllowPartialInput:          true,
		Workers:                    defaults.CaptureWorkers(),
		PacketBufferSize:           defaults.PacketBuffer,
		SnapLen:                    defaults.SnapLen,
		BaseLayer:                  utils.GetBaseLayer("ethernet"),
		DecodeOptions:              utils.GetDecodeOptions("default"),
		NoPrompt:                   true,
		NoSignalHandling:           true,
		DecoderConfig:              decoder,
		ResolverConfig:             inProcessResolverConfig(),
	})
	defer c.Stop()
	c.Bpf, c.InputFile = pass.bpf, pass.input
	pcap, err := collector.IsPcap(pass.input)
	switch {
	case err != nil:
	case pass.bpf != "":
		err = c.CollectBPF(pass.input, pass.bpf)
	case pcap:
		err = c.CollectPcap(pass.input)
	default:
		err = c.CollectPcapNG(pass.input)
	}
	if err != nil {
		return fmt.Errorf("record connection snapshots: %w", err)
	}
	return nil
}
