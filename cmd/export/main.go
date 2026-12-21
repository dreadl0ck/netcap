/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package export

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"

	"github.com/dreadl0ck/netcap/internal/table"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/urfave/cli/v3"

	"github.com/dreadl0ck/netcap"
	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/collector"
	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/metrics"
	"github.com/dreadl0ck/netcap/internal/mlfeatures"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/internal/utils"
	"github.com/dreadl0ck/netcap/types"
)

// Run parses the subcommand flags and handles the arguments.
// This is a compatibility wrapper for the old Run() interface.
func Run() {
	// Remove date/time from log output to prevent duplicate timestamps
	// when running in Docker/systemd (which add their own timestamps)
	log.SetFlags(0)

	// Create a new CLI app just for parsing flags
	cmd := &cli.Command{
		Name:  "export",
		Usage: "export audit records",
		Flags: GetFlags(),
		Action: func(ctx context.Context, c *cli.Command) error {
			return RunWithContext(ctx, c)
		},
	}

	if err := cmd.Run(context.Background(), os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// RunWithContext runs the export command with a CLI context.
func RunWithContext(ctx context.Context, c *cli.Command) error {
	if c.Bool("gen-config") {
		return fmt.Errorf("export --gen-config is not implemented; use NC_* environment variables or command flags")
	}

	if c.Bool("interfaces") {
		utils.ListAllNetworkInterfaces()
		return nil
	}

	if c.Bool("ml-features") {
		return exportMLFeatures(c)
	}

	flagInput := c.String("read")
	flagInterface := c.String("iface")
	flagDir := c.String("dir")

	// set data source
	var source string
	switch {
	case flagInput != "":
		source = flagInput
	case flagInterface != "":
		source = flagInterface
	default:
		source = "unknown"
	}

	// register metrics
	for _, m := range types.Metrics {
		prometheus.MustRegister(m)
	}

	flagMetricsAddress := c.String("address")

	// Set helper variables for utility functions
	currentMemBufferSize = c.Int("membuf-size")
	currentReplayMode = c.Bool("replay")
	currentDumpJSON = c.Bool("dumpJson")

	switch {
	case filepath.Ext(flagInput) == defaults.FileExtension || filepath.Ext(flagInput) == ".gz":
		metrics.ServeMetricsAt(flagMetricsAddress, nil)
		exportFile(flagInput)
	case flagDir != "":
		metrics.ServeMetricsAt(flagMetricsAddress, nil)
		exportDir(flagDir)
	case flagInput != "" || flagInterface != "":
		if c.Bool("replay") {
			log.Fatal("replay flag is set, but replaying the audit records is only possible when exporting audit records.")
		}

		if flagInput != "" {
			// stat file
			stat, errStat := os.Stat(flagInput)
			if errStat != nil {
				log.Fatal("failed to stat input:", errStat)
			}

			// check if its a directory
			if stat.IsDir() {
				exportDir(flagInput)
				return nil
			}
		}

		// it's a file
		// parse PCAP file or live from interface
		// init collector
		coll := collector.New(collector.Config{
			WriteUnknownPackets: !c.Bool("ignore-unknown"),
			Workers:             c.Int("workers"),
			PacketBufferSize:    c.Int("pbuf"),
			SnapLen:             c.Int("snaplen"),
			Promisc:             c.Bool("promisc"),
			LogErrors:           c.Bool("log-errors"),
			DecoderConfig: &config.Config{
				Buffer:               c.Bool("buf"),
				Compression:          c.Bool("compress"),
				CSV:                  c.Bool("csv"),
				IncludeDecoders:      c.String("include"),
				ExcludeDecoders:      c.String("exclude"),
				Out:                  c.String("out"),
				Source:               source,
				IncludePayloads:      c.Bool("payload"),
				ExportMetrics:        true,
				AddContext:           c.Bool("context"),
				MemBufferSize:        c.Int("membuf-size"),
				FlushEvery:           c.Int("flushevery"),
				DefragIPv4:           c.Bool("ip4defrag"),
				Checksum:             c.Bool("checksum"),
				NoOptCheck:           c.Bool("nooptcheck"),
				IgnoreFSMerr:         c.Bool("ignorefsmerr"),
				AllowMissingInit:     c.Bool("allowmissinginit"),
				ModbusRTUEndpoints:   c.String("modbus-rtu-endpoints"),
				DNP3PointMap:         c.String("dnp3-point-map"),
				Debug:                c.Bool("debug"),
				HexDump:              c.Bool("hexdump"),
				WaitForConnections:   c.Bool("wait-conns"),
				WriteIncomplete:      c.Bool("writeincomplete"),
				MemProfile:           c.String("memprofile"),
				ConnFlushInterval:    c.Int("conn-flush-interval"),
				ConnTimeOut:          c.Duration("conn-timeout"),
				FlowFlushInterval:    c.Int("flow-flush-interval"),
				FlowTimeOut:          c.Duration("flow-timeout"),
				CloseInactiveTimeOut: c.Duration("close-inactive-timeout"),
				ClosePendingTimeOut:  c.Duration("close-pending-timeout"),
				FileStorage:          c.String("fileStorage"),
				CalculateEntropy:     c.Bool("entropy"),
				Quiet:                false,
				PrintProgress:        false,
			},
			BaseLayer:     utils.GetBaseLayer(c.String("base")),
			DecodeOptions: utils.GetDecodeOptions(c.String("opts")),
			// FileStorage:   defaults.FileStorage, // TODO:
			DPI:        c.Bool("dpi"),
			DPIModules: c.String("dpi-modules"),
			DPIWorkers: c.Int("dpi-workers"),
			ResolverConfig: resolvers.Config{
				ReverseDNS:    c.Bool("reverse-dns"),
				LocalDNS:      c.Bool("local-dns"),
				MACDB:         c.Bool("macDB"),
				JA4DB:         c.Bool("ja4DB"),
				ServiceDB:     c.Bool("serviceDB"),
				GeolocationDB: c.Bool("geoDB"),
				GeoProviders:  c.String("geoProviders"),
			},
			OutDirPermission:      0o700,
			FreeOSMem:             0,
			ReassembleConnections: true,
		})

		metrics.ServeMetricsAt(flagMetricsAddress, coll)

		netio.PrintLogo()

		// print configuration as table
		table.Render(os.Stdout, []string{"Setting", "Value"}, [][]string{
			{"Workers", strconv.Itoa(c.Int("workers"))},
			{"MemBuffer", strconv.FormatBool(c.Bool("buf"))},
			{"Compression", strconv.FormatBool(c.Bool("compress"))},
			{"PacketBuffer", strconv.Itoa(c.Int("pbuf"))},
		})
		fmt.Println() // add a newline

		flagBPF := c.String("bpf")

		// collect traffic live from named interface
		if flagInterface != "" {
			err := coll.CollectLive(flagInterface, flagBPF, context.Background())
			if err != nil {
				log.Fatal("failed to collect live packets: ", err)
			}

			return nil
		}

		// in case a BPF should be set, the gopacket/pcap version with libpcap bindings needs to be used
		// setting BPF filters is not yet supported by the pcapgo package
		if flagBPF != "" {
			if err := coll.CollectBPF(flagInput, flagBPF); err != nil {
				log.Fatal("failed to set BPF: ", err)
			}

			return nil
		}

		// if not, use native pcapgo version
		isPcap, errCheck := collector.IsPcap(flagInput)
		if errCheck != nil {
			// invalid path
			fmt.Println("failed to open file:", errCheck)
			os.Exit(1)
		}

		if isPcap {
			if err := coll.CollectPcap(flagInput); err != nil {
				log.Fatal("failed to collect audit records from pcap file: ", err)
			}
		} else {
			if err := coll.CollectPcapNG(flagInput); err != nil {
				log.Fatal("failed to collect audit records from pcapng file: ", err)
			}
		}

		// memory profiling
		if c.Bool("memprof") {
			f, errProfile := os.Create("netcap-" + netcap.Version + ".mem.profile")
			if errProfile != nil {
				log.Fatal("failed create memory profile: ", errProfile)
			}

			if err := pprof.WriteHeapProfile(f); err != nil {
				log.Fatal("failed to write heap profile: ", err)
			}

			err := f.Close()
			if err != nil {
				panic("failed to write memory profile: " + err.Error())
			}
		}
	default:
		log.Fatal("nothing to do.")
	}

	// wait until the end of time
	<-make(chan bool)
	return nil
}

func exportMLFeatures(c *cli.Command) error {
	schema, err := mlfeatures.NormalizeSchema(c.String("ml-schema"))
	if err != nil {
		return err
	}
	path := c.String("dir")
	if path == "" {
		path = c.String("read")
	}
	if path == "" {
		return fmt.Errorf("ml-features requires -dir <capture> or -read Connection.ncap[.gz]")
	}
	return mlfeatures.Export(path, schema, c.Bool("ml-features-named"), c.String("ml-features-out"))
}
