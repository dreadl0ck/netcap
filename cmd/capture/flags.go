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

package capture

import (
	"context"
	"fmt"
	"runtime"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/dreadl0ck/netcap/defaults"
	behaviorcommand "github.com/dreadl0ck/netcap/internal/behavior/command"
	"github.com/dreadl0ck/netcap/internal/resolvers"
)

// Flags returns all flag names.
func Flags() (flags []string) {
	for _, f := range GetFlags() {
		flags = append(flags, f.Names()[0])
	}
	return flags
}

// GetFlags returns the CLI flags for the capture subcommand.
func GetFlags() []cli.Flag {
	return append([]cli.Flag{
		&cli.BoolFlag{Name: "pcapng-merge-sections", Usage: "treat matching section-local interfaces as continuous across concatenated PCAPNG sections", Sources: cli.EnvVars("NC_PCAPNG_MERGE_SECTIONS")},
		&cli.BoolFlag{Name: "allow-partial-input", Usage: "accept a truncated or snapshot-truncated final capture record at EOF, keep valid audit records, and exit 0 with a warning", Sources: cli.EnvVars("NC_ALLOW_PARTIAL_INPUT")},
		&cli.BoolFlag{Name: "stage-input", Usage: "copy the capture onto a local scratch filesystem before extraction; useful when the source is a high-latency mount such as WSL 9p/drvfs", Sources: cli.EnvVars("NC_STAGE_INPUT")},
		&cli.StringFlag{Name: "input-scratch-dir", Usage: "directory for staged capture copies (default: OS temporary directory)", Sources: cli.EnvVars("NC_INPUT_SCRATCH_DIR")},
		&cli.StringFlag{Name: "firewall-policy", Usage: "explicit audit-record response policy (retrospective; does not intercept completed transactions)"},
		&cli.StringFlag{Name: "firewall-effects-config", Usage: "explicit response broker JSON; dispatch only during -iface live capture"},
		&cli.BoolFlag{Name: "firewall-schema", Usage: "print versioned audit policy field types, sensitivity and projection bounds as JSON, then exit"},
		&cli.BoolFlag{Name: "network-detection", Value: true, Usage: "capture-time network threat and policy detections", Sources: cli.EnvVars("NC_NETWORK_DETECTION")},
		&cli.StringFlag{Name: "network-detection-config", Usage: "bounded JSON thresholds, approved sources and versioned indicators", Sources: cli.EnvVars("NC_NETWORK_DETECTION_CONFIG")},
		&cli.BoolFlag{Name: "evidence-links", Value: true, Usage: "serve related evidence across protocols in the WebUI (/api/evidence/related)", Sources: cli.EnvVars("NC_EVIDENCE_LINKS")},
		&cli.BoolFlag{Name: "dns-resolution-context", Value: true, Usage: "snapshot matched UDP DNS answers onto Connection records for capture-time rules", Sources: cli.EnvVars("NC_DNS_RESOLUTION_CONTEXT")},
		&cli.DurationFlag{Name: "evidence-links-window", Value: time.Hour, Usage: "maximum time between a DNS answer and a connection, and the Community ID window outside connections", Sources: cli.EnvVars("NC_EVIDENCE_LINKS_WINDOW")},
		&cli.Int64Flag{Name: "evidence-links-max-records", Value: 1_000_000, Usage: "records indexed per output directory before linking reports truncation", Sources: cli.EnvVars("NC_EVIDENCE_LINKS_MAX_RECORDS")},
		&cli.IntFlag{Name: "evidence-links-max-links", Value: 500, Usage: "related records returned per query", Sources: cli.EnvVars("NC_EVIDENCE_LINKS_MAX_LINKS")},
		&cli.BoolFlag{
			Name:    "gen-config",
			Hidden:  true,
			Usage:   "generate config",
			Sources: cli.EnvVars("NC_GEN_CONFIG"),
		},
		&cli.BoolFlag{
			Name:    "gen-elastic-indices",
			Usage:   "generate elastic indices and mapping",
			Sources: cli.EnvVars("NC_GEN_ELASTIC_INDICES"),
		},
		&cli.StringFlag{
			Name:    "config",
			Usage:   "read configuration from file at path",
			Sources: cli.EnvVars("NC_CONFIG"),
		},
		&cli.StringFlag{
			Name:    "read",
			Usage:   "read specified file, can either be a pcap or netcap audit record file",
			Sources: cli.EnvVars("NC_READ"),
		},
		&cli.StringFlag{
			Name:    "metrics",
			Usage:   "serve metrics at",
			Sources: cli.EnvVars("NC_METRICS"),
		},
		&cli.StringFlag{
			Name:    "out",
			Usage:   "specify output directory, will be created if it does not exist",
			Sources: cli.EnvVars("NC_OUT"),
		},
		&cli.DurationFlag{
			Name:    "timeout",
			Value:   1 * time.Second,
			Usage:   "set the libpcap read timeout for live capture; non-positive values use a 100ms cancellation interval",
			Sources: cli.EnvVars("NC_TIMEOUT"),
		},
		&cli.StringFlag{
			Name:    "labels",
			Usage:   "path to attacks for labeling audit records",
			Sources: cli.EnvVars("NC_LABELS"),
		},
		&cli.DurationFlag{
			Name:    "scatter-duration",
			Value:   5 * time.Minute,
			Usage:   "interval for scatter chart",
			Sources: cli.EnvVars("NC_SCATTER_DURATION"),
		},
		&cli.BoolFlag{
			Name:    "scatter",
			Value:   true,
			Usage:   "generate a scatter plot for labeled audit records",
			Sources: cli.EnvVars("NC_SCATTER"),
		},
		&cli.BoolFlag{
			Name:    "pps",
			Usage:   "generate a line plot for throughput in packets per second",
			Sources: cli.EnvVars("NC_PPS"),
		},
		&cli.StringFlag{
			Name:    "bpf",
			Usage:   "supply a BPF filter to use prior to processing packets with netcap",
			Sources: cli.EnvVars("NC_BPF"),
		},
		&cli.StringFlag{
			Name:    "include",
			Usage:   "include specific decoders",
			Sources: cli.EnvVars("NC_INCLUDE"),
		},
		&cli.StringFlag{
			Name:    "exclude",
			Usage:   "exclude specific decoders",
			Sources: cli.EnvVars("NC_EXCLUDE"),
		},
		&cli.BoolFlag{
			Name:    "decoders",
			Usage:   "show all available decoders",
			Sources: cli.EnvVars("NC_DECODERS"),
		},
		&cli.BoolFlag{
			Name:    "overview",
			Usage:   "print a list of all available decoders and fields",
			Sources: cli.EnvVars("NC_OVERVIEW"),
		},
		&cli.StringFlag{
			Name:    "iface",
			Usage:   "attach to network interface and capture in live mode",
			Sources: cli.EnvVars("NC_IFACE"),
		},
		&cli.BoolFlag{
			Name:    "compress",
			Value:   true,
			Usage:   "compress output with gzip",
			Sources: cli.EnvVars("NC_COMPRESS"),
		},
		&cli.BoolFlag{
			Name:    "buf",
			Value:   true,
			Usage:   "buffer data in memory before writing to disk",
			Sources: cli.EnvVars("NC_BUF"),
		},
		&cli.IntFlag{
			Name:    "workers",
			Value:   defaults.CaptureWorkers(),
			Usage:   "number of workers",
			Sources: cli.EnvVars("NC_WORKERS"),
		},
		&cli.IntFlag{
			Name:    "pbuf",
			Value:   defaults.PacketBuffer,
			Usage:   "set packet buffer size, for channels that feed data to workers",
			Sources: cli.EnvVars("NC_PBUF"),
		},
		&cli.StringFlag{
			Name:    "analyzer",
			Usage:   "the analyzer to use",
			Sources: cli.EnvVars("NC_ANALYZER"),
		},
		&cli.BoolFlag{
			Name:    "cpuprof",
			Usage:   "create cpu profile",
			Sources: cli.EnvVars("NC_CPUPROF"),
		},
		&cli.BoolFlag{
			Name:    "memprof",
			Usage:   "create memory profile",
			Sources: cli.EnvVars("NC_MEMPROF"),
		},
		&cli.BoolFlag{
			Name:    "ignore-unknown",
			Value:   true,
			Usage:   "disable writing unknown packets into a pcap file",
			Sources: cli.EnvVars("NC_IGNORE_UNKNOWN"),
		},
		&cli.BoolFlag{
			Name:    "promisc",
			Value:   true,
			Usage:   "toggle promiscuous mode for live capture",
			Sources: cli.EnvVars("NC_PROMISC"),
		},
		&cli.IntFlag{
			Name:    "snaplen",
			Value:   defaults.SnapLen,
			Usage:   "configure snaplen for live capture from interface",
			Sources: cli.EnvVars("NC_SNAPLEN"),
		},
		&cli.IntFlag{
			Name:    "live-buffer-mb",
			Value:   32,
			Usage:   "libpcap kernel buffer for live capture on macOS and Windows in MiB (0 = libpcap default); Linux packet sockets keep the system default",
			Sources: cli.EnvVars("NC_LIVE_BUFFER_MB"),
			Action: func(_ context.Context, _ *cli.Command, value int) error {
				if value < 0 || value > 1024 {
					return fmt.Errorf("live-buffer-mb must be between 0 and 1024")
				}
				return nil
			},
		},
		&cli.BoolFlag{
			Name:    "time",
			Usage:   "print processing time even in quiet mode",
			Sources: cli.EnvVars("NC_TIME"),
		},
		&cli.StringFlag{
			Name:    "base",
			Value:   "ethernet",
			Usage:   "select base layer",
			Sources: cli.EnvVars("NC_BASE"),
		},
		&cli.StringFlag{
			Name:    "opts",
			Value:   "default",
			Usage:   "select decoding options",
			Sources: cli.EnvVars("NC_OPTS"),
		},
		&cli.BoolFlag{
			Name:    "payload",
			Usage:   "capture payload for supported layers",
			Sources: cli.EnvVars("NC_PAYLOAD"),
		},
		&cli.BoolFlag{
			Name:    "csv",
			Usage:   "output data as CSV",
			Sources: cli.EnvVars("NC_CSV"),
		},
		&cli.BoolFlag{
			Name:    "unix",
			Usage:   "output data via unix sockets",
			Sources: cli.EnvVars("NC_UNIX"),
		},
		&cli.BoolFlag{
			Name:    "null",
			Usage:   "write no data to disk",
			Sources: cli.EnvVars("NC_NULL"),
		},
		&cli.BoolFlag{
			Name:    "elastic",
			Usage:   "write data to elastic db",
			Sources: cli.EnvVars("NC_ELASTIC"),
		},
		&cli.StringFlag{
			Name:    "elastic-addrs",
			Usage:   "elastic db endpoints to write data to",
			Sources: cli.EnvVars("NC_ELASTIC_ADDRS"),
		},
		&cli.StringFlag{
			Name:    "elastic-user",
			Usage:   "elastic db username",
			Sources: cli.EnvVars("NC_ELASTIC_USER"),
		},
		&cli.StringFlag{
			Name:    "elastic-pass",
			Usage:   "elastic db password",
			Sources: cli.EnvVars("NC_ELASTIC_PASS"),
		},
		&cli.IntFlag{
			Name:    "elastic-bulk-gopacket",
			Value:   2000,
			Usage:   "elastic bulk size for gopacket audit records",
			Sources: cli.EnvVars("NC_ELASTIC_BULK_GOPACKET"),
		},
		&cli.IntFlag{
			Name:    "elastic-bulk-custom",
			Value:   1000,
			Usage:   "elastic bulk size for custom audit records",
			Sources: cli.EnvVars("NC_ELASTIC_BULK_CUSTOM"),
		},
		&cli.StringFlag{
			Name:    "kibana",
			Usage:   "kibana endpoint URL",
			Sources: cli.EnvVars("NC_KIBANA"),
		},
		&cli.BoolFlag{
			Name:    "proto",
			Value:   true,
			Usage:   "output data as protobuf",
			Sources: cli.EnvVars("NC_PROTO"),
		},
		&cli.BoolFlag{
			Name:    "json",
			Usage:   "output data as JSON",
			Sources: cli.EnvVars("NC_JSON"),
		},
		&cli.BoolFlag{
			Name:    "context",
			Value:   true,
			Usage:   "add packet flow context to selected audit records",
			Sources: cli.EnvVars("NC_CONTEXT"),
		},
		&cli.BoolFlag{
			Name:    "http-shutdown",
			Usage:   "create local endpoint to trigger teardown via HTTP",
			Sources: cli.EnvVars("NC_HTTP_SHUTDOWN"),
		},
		&cli.IntFlag{
			Name:    "membuf-size",
			Value:   defaults.BufferSize,
			Usage:   "set size for membuf",
			Sources: cli.EnvVars("NC_MEMBUF_SIZE"),
		},
		&cli.BoolFlag{
			Name:    "interfaces",
			Usage:   "list all visible network interfaces",
			Sources: cli.EnvVars("NC_INTERFACES"),
		},
		&cli.BoolFlag{
			Name:    "quiet",
			Usage:   "don't print infos to stdout",
			Sources: cli.EnvVars("NC_QUIET"),
		},
		&cli.BoolFlag{
			Name:    "progress",
			Usage:   "force printing progress to stderr even in quiet mode",
			Sources: cli.EnvVars("NC_PROGRESS"),
		},
		&cli.StringFlag{
			Name:    "fileStorage",
			Value:   "files",
			Usage:   "path to extracted files (relative to output directory, empty string disables file extraction)",
			Sources: cli.EnvVars("NC_FILESTORAGE"),
		},
		&cli.StringFlag{
			Name:    "file-config",
			Usage:   "path to file extraction configuration YAML file",
			Sources: cli.EnvVars("NC_FILE_CONFIG"),
		},
		&cli.BoolFlag{
			Name:    "reverse-dns",
			Usage:   "resolve ips to domains via the operating systems default dns resolver",
			Sources: cli.EnvVars("NC_REVERSE_DNS"),
		},
		&cli.BoolFlag{
			Name:    "local-dns",
			Usage:   "resolve DNS locally via hosts file in the database dir",
			Sources: cli.EnvVars("NC_LOCAL_DNS"),
		},
		&cli.BoolFlag{
			Name:    "macDB",
			Value:   true,
			Usage:   "use mac to vendor database for device profiling",
			Sources: cli.EnvVars("NC_MACDB"),
		},
		&cli.BoolFlag{
			Name:    "ja4DB",
			Usage:   "use a locally supplied JA4+ database (requires a ja4plus build)",
			Sources: cli.EnvVars("NC_JA4DB"),
		},
		&cli.BoolFlag{
			Name:    "serviceDB",
			Value:   true,
			Usage:   "use serviceDB for device profiling",
			Sources: cli.EnvVars("NC_SERVICEDB"),
		},
		&cli.BoolFlag{
			Name:    "geoDB",
			Value:   true,
			Usage:   "use geolocation for device profiling",
			Sources: cli.EnvVars("NC_GEODB"),
		},
		&cli.StringFlag{
			Name:    "geoProviders",
			Usage:   "ordered GeoIP providers: dbip, geolite2, ip2location, or a comma-separated order (default dbip,geolite2)",
			Sources: cli.EnvVars("NC_GEO_PROVIDERS"),
			Action: func(_ context.Context, _ *cli.Command, value string) error {
				if value == "" {
					return nil
				}
				_, err := resolvers.ParseGeoProviders(value)
				return err
			},
		},
		&cli.BoolFlag{
			Name:    "dpi",
			Value:   true,
			Usage:   "use DPI libs to enrich IPProfile audit records",
			Sources: cli.EnvVars("NC_DPI"),
		},
		&cli.StringFlag{
			Name:    "dpi-modules",
			Usage:   "DPI modules to use (comma-separated: lpi,ndpi,go). If empty, all modules will be used",
			Sources: cli.EnvVars("NC_DPI_MODULES"),
		},
		&cli.IntFlag{
			Name:    "dpi-workers",
			Usage:   "independent DPI contexts (0: automatic, up to 8; 1: minimum native context memory)",
			Sources: cli.EnvVars("NC_DPI_WORKERS"),
		},
		&cli.IntFlag{
			Name:    "free-os-mem",
			Usage:   "free OS memory every X minutes, disabled if set to 0",
			Sources: cli.EnvVars("NC_FREE_OS_MEM"),
		},
		&cli.BoolFlag{
			Name:    "reassemble-connections",
			Value:   true,
			Usage:   "reassemble TCP connections",
			Sources: cli.EnvVars("NC_REASSEMBLE_CONNECTIONS"),
		},
		&cli.BoolFlag{Name: "flow-exports", Value: true, Usage: "normalize NetFlow v5/v9, IPFIX and sFlow metadata with collection health", Sources: cli.EnvVars("NC_FLOW_EXPORTS")},
		&cli.BoolFlag{Name: "capture-evidence", Value: true, Usage: "write capture identity, configuration and health manifest", Sources: cli.EnvVars("NC_CAPTURE_EVIDENCE")},
		&cli.BoolFlag{Name: "retain-packets", Usage: "retain bounded rotating PCAPNG segments", Sources: cli.EnvVars("NC_RETAIN_PACKETS")},
		&cli.Int64Flag{Name: "packet-segment-mb", Value: 32, Usage: "retained segment target size in MiB", Sources: cli.EnvVars("NC_PACKET_SEGMENT_MB")},
		&cli.Int64Flag{Name: "packet-retention-mb", Value: 512, Usage: "retained packet disk budget in MiB", Sources: cli.EnvVars("NC_PACKET_RETENTION_MB")},
		&cli.StringFlag{Name: "flow-export-ports", Value: "2055,4739,6343,9995,9996", Usage: "UDP destination ports observed as flow exports", Sources: cli.EnvVars("NC_FLOW_EXPORT_PORTS")},
		&cli.BoolFlag{
			Name:    "tcp-debug",
			Usage:   "add debug output for TCP connections to debug.log",
			Sources: cli.EnvVars("NC_TCP_DEBUG"),
		},
		&cli.BoolFlag{
			Name:    "conns",
			Usage:   "save raw TCP connections",
			Sources: cli.EnvVars("NC_CONNS"),
		},
		&cli.BoolFlag{
			Name:    "entropy",
			Usage:   "enable entropy calculation for Eth,IP,TCP and UDP payloads",
			Sources: cli.EnvVars("NC_ENTROPY"),
		},
		&cli.BoolFlag{
			Name:    "log-errors",
			Usage:   "enable verbose packet decoding error logging",
			Sources: cli.EnvVars("NC_LOG_ERRORS"),
		},
		&cli.IntFlag{
			Name:    "flushevery",
			Value:   defaults.FlushEvery,
			Usage:   "flush assembler every N packets",
			Sources: cli.EnvVars("NC_FLUSHEVERY"),
		},
		&cli.BoolFlag{
			Name:    "ip4defrag",
			Value:   defaults.DefragIPv4,
			Usage:   "reassemble IPv4 fragments; false retains fragment evidence without transport decoding",
			Sources: cli.EnvVars("NC_IP4DEFRAG"),
		},
		&cli.BoolFlag{
			Name:    "checksum",
			Value:   defaults.Checksum,
			Usage:   "check TCP checksum",
			Sources: cli.EnvVars("NC_CHECKSUM"),
		},
		&cli.BoolFlag{
			Name:    "nooptcheck",
			Value:   defaults.NoOptCheck,
			Usage:   "do not check TCP options (useful to ignore MSS on captures with TSO)",
			Sources: cli.EnvVars("NC_NOOPTCHECK"),
		},
		&cli.BoolFlag{
			Name:    "ignorefsmerr",
			Value:   defaults.IgnoreFSMErr,
			Usage:   "ignore TCP FSM errors",
			Sources: cli.EnvVars("NC_IGNOREFSMERR"),
		},
		&cli.BoolFlag{
			Name:    "allowmissinginit",
			Value:   defaults.AllowMissingInit,
			Usage:   "support streams without SYN/SYN+ACK/ACK sequence",
			Sources: cli.EnvVars("NC_ALLOWMISSINGINIT"),
		},
		&cli.StringFlag{Name: "modbus-rtu-endpoints", Usage: "RTU-over-TCP destination allowlist (comma-separated IP:port or [IPv6]:port)", Sources: cli.EnvVars("NC_MODBUS_RTU_ENDPOINTS")},
		&cli.StringFlag{Name: "dnp3-point-map", Usage: "CSV of outstation,group,index,name resolving DNP3 point indexes", Sources: cli.EnvVars("NC_DNP3_POINT_MAP")},
		&cli.BoolFlag{
			Name:    "hexdump",
			Usage:   "dump packets used in stream reassembly as hex to the reassembly.log file",
			Sources: cli.EnvVars("NC_HEXDUMP"),
		},
		&cli.BoolFlag{
			Name:    "wait-conns",
			Value:   true,
			Usage:   "wait for all connections to finish processing before cleanup",
			Sources: cli.EnvVars("NC_WAIT_CONNS"),
		},
		&cli.BoolFlag{
			Name:    "writeincomplete",
			Usage:   "write incomplete response",
			Sources: cli.EnvVars("NC_WRITEINCOMPLETE"),
		},
		&cli.IntFlag{
			Name:    "sbuf-size",
			Value:   10,
			Usage:   "channel capacity for stream decoder work; 0 = unbuffered",
			Sources: cli.EnvVars("NC_SBUF_SIZE"),
		},
		&cli.BoolFlag{
			Name:    "reassembly-debug",
			Usage:   "if true, the reassembly will log verbose debugging information",
			Sources: cli.EnvVars("NC_REASSEMBLY_DEBUG"),
		},
		&cli.BoolFlag{
			Name:    "y",
			Usage:   "answer yes to all prompts",
			Sources: cli.EnvVars("NC_Y"),
		},
		&cli.BoolFlag{
			Name:    "debug",
			Usage:   "display debug information",
			Sources: cli.EnvVars("NC_DEBUG"),
		},
		&cli.StringFlag{
			Name:    "memprofile",
			Usage:   "write memory profile",
			Sources: cli.EnvVars("NC_MEMPROFILE"),
		},
		&cli.StringFlag{
			Name:    "pprof",
			Usage:   "start pprof HTTP server on specified address (e.g., localhost:6060)",
			Sources: cli.EnvVars("NC_PPROF"),
		},
		&cli.IntFlag{
			Name:    "conn-flush-interval",
			Value:   defaults.ConnFlushInterval,
			Usage:   "flush connections every X flows",
			Sources: cli.EnvVars("NC_CONN_FLUSH_INTERVAL"),
		},
		&cli.DurationFlag{
			Name:    "conn-timeout",
			Value:   defaults.ConnTimeOut,
			Usage:   "close connections older than X seconds",
			Sources: cli.EnvVars("NC_CONN_TIMEOUT"),
		},
		&cli.IntFlag{
			Name:    "flow-flush-interval",
			Value:   defaults.FlowFlushInterval,
			Usage:   "flushes flows every X flows",
			Sources: cli.EnvVars("NC_FLOW_FLUSH_INTERVAL"),
		},
		&cli.DurationFlag{
			Name:    "flow-timeout",
			Value:   defaults.FlowTimeOut,
			Usage:   "closes flows older than flowTimeout",
			Sources: cli.EnvVars("NC_FLOW_TIMEOUT"),
		},
		&cli.DurationFlag{
			Name:    "close-pending-timeout",
			Value:   defaults.ClosePendingTimeout,
			Usage:   "reassembly: close connections that have pending bytes",
			Sources: cli.EnvVars("NC_CLOSE_PENDING_TIMEOUT"),
		},
		&cli.DurationFlag{
			Name:    "live-maintenance-interval",
			Value:   time.Second,
			Usage:   "live reassembly maintenance interval; negative disables idle expiry (independent of output snapshots)",
			Sources: cli.EnvVars("NC_LIVE_MAINTENANCE_INTERVAL"),
		},
		&cli.DurationFlag{
			Name:    "live-flush-interval",
			Usage:   "live audit-output snapshot interval; zero disables snapshots (does not expire streams)",
			Sources: cli.EnvVars("NC_LIVE_FLUSH_INTERVAL"),
		},
		&cli.DurationFlag{
			Name:    "close-inactive-timeout",
			Value:   defaults.CloseInactiveTimeout,
			Usage:   "reassembly: close connections that are inactive",
			Sources: cli.EnvVars("NC_CLOSE_INACTIVE_TIMEOUT"),
		},
		&cli.BoolFlag{
			Name:    "re2",
			Value:   true,
			Usage:   "legacy compatibility option; service signatures now use bounded protocol parsers",
			Sources: cli.EnvVars("NC_RE2"),
		},
		&cli.BoolFlag{
			Name:    "stop-after-harvester-match",
			Value:   true,
			Usage:   "stop processing the conversation after the first credential harvester returned a result",
			Sources: cli.EnvVars("NC_STOP_AFTER_HARVESTER_MATCH"),
		},
		&cli.BoolFlag{
			Name:    "stop-after-service-match",
			Value:   true,
			Usage:   "legacy compatibility option; service signature matches are deterministic",
			Sources: cli.EnvVars("NC_STOP_AFTER_SERVICE_MATCH"),
		},
		&cli.BoolFlag{
			Name:    "stop-after-service-category-miss",
			Value:   true,
			Usage:   "legacy compatibility option; service signatures do not depend on port categories",
			Sources: cli.EnvVars("NC_STOP_AFTER_SERVICE_CATEGORY_MISS"),
		},
		&cli.BoolFlag{
			Name:    "ignore-init-errors",
			Value:   true,
			Usage:   "ignore errors from initializing custom decoders",
			Sources: cli.EnvVars("NC_IGNORE_INIT_ERRORS"),
		},
		&cli.BoolFlag{
			Name:    "disable-generic-software-harvester",
			Value:   true,
			Usage:   "disable the generic software harvester regex",
			Sources: cli.EnvVars("NC_DISABLE_GENERIC_SOFTWARE_HARVESTER"),
		},
		&cli.BoolFlag{
			Name:    "remove-closed-streams",
			Usage:   "remove tcp streams that receive a FIN or RST packet from the stream pool",
			Sources: cli.EnvVars("NC_REMOVE_CLOSED_STREAMS"),
		},
		&cli.BoolFlag{
			Name:    "encode",
			Usage:   "encode data written into CSV file",
			Sources: cli.EnvVars("NC_ENCODE"),
		},
		&cli.IntFlag{
			Name:    "bsize",
			Value:   256,
			Usage:   "size of the stored service banners in bytes",
			Sources: cli.EnvVars("NC_BSIZE"),
		},
		&cli.IntFlag{
			Name:    "hbsize",
			Value:   256,
			Usage:   "max bytes per stream passed to credential harvesters (prevents processing large file transfers, recommended: 512-8192)",
			Sources: cli.EnvVars("NC_HBSIZE"),
		},
		&cli.StringFlag{
			Name:    "reCustom",
			Usage:   "possibility of passing a custom regex for harvesting credentials",
			Sources: cli.EnvVars("NC_RECUSTOM"),
		},
		&cli.StringFlag{
			Name:    "harvesters-config",
			Usage:   "path to harvesters configuration YAML file",
			Sources: cli.EnvVars("NC_HARVESTERS_CONFIG"),
		},
		&cli.IntFlag{
			Name:    "stream-buffer",
			Value:   10,
			Usage:   "input channel size for TCP / UDP stream processors",
			Sources: cli.EnvVars("NC_STREAM_BUFFER"),
		},
		&cli.IntFlag{
			Name:    "stream-workers",
			Value:   runtime.NumCPU(),
			Usage:   "number of TCP / UDP stream workers",
			Sources: cli.EnvVars("NC_STREAM_WORKERS"),
		},
		&cli.IntFlag{
			Name:    "max-stream-bytes",
			Value:   100 << 20,
			Usage:   "maximum number of bytes to reassemble per stream direction (0 = unlimited)",
			Sources: cli.EnvVars("NC_MAX_STREAM_BYTES"),
		},
		&cli.IntFlag{
			Name:    "max-buffered-pages-per-conn",
			Usage:   "out-of-order page pressure threshold per connection (0 = unlimited, ~1900 bytes per page)",
			Sources: cli.EnvVars("NC_MAX_BUFFERED_PAGES_PER_CONN"),
		},
		&cli.IntFlag{
			Name:    "max-buffered-pages-total",
			Usage:   "out-of-order page pressure threshold per worker assembler (0 = unlimited, ~1900 bytes per page)",
			Sources: cli.EnvVars("NC_MAX_BUFFERED_PAGES_TOTAL"),
		},
		&cli.Int64Flag{
			Name:    "max-retained-tcp-bytes",
			Value:   defaults.MaxRetainedTCPBytes,
			Usage:   "maximum copied TCP reader payload across all workers (bytes, default 1 GiB, 0 = unlimited); an explicit value aborts capture on exhaustion unless -local-retained-payload-loss, the default degrades affected flows (exit 2) for -read/-iface and is off with -incremental-http",
			Sources: cli.EnvVars("NC_MAX_RETAINED_TCP_BYTES"),
			Action: func(_ context.Context, _ *cli.Command, value int64) error {
				if value < 0 {
					return fmt.Errorf("max-retained-tcp-bytes cannot be negative")
				}
				return nil
			},
		},
		&cli.Int64Flag{
			Name:    "max-retained-reassembly-bytes",
			Value:   defaults.MaxRetainedReassemblyBytes,
			Usage:   "maximum TCP reassembly page allocation bytes shared by all workers (0 = unlimited, excludes parser state and RSS); exhaustion aborts capture",
			Sources: cli.EnvVars("NC_MAX_RETAINED_REASSEMBLY_BYTES"),
			Action: func(_ context.Context, _ *cli.Command, value int64) error {
				if value < 0 {
					return fmt.Errorf("max-retained-reassembly-bytes cannot be negative")
				}
				return nil
			},
		},
		&cli.BoolFlag{Name: "http-exchange-ids", Usage: "attach producer-scoped exchange IDs to HTTP audits", Sources: cli.EnvVars("NC_HTTP_EXCHANGE_IDS")},
		&cli.BoolFlag{Name: "protocol-evidence", Usage: "attach Connection ownership and replay availability to supported protocol audits in file and live captures"},
		&cli.BoolFlag{Name: "device-profile-snapshots", Usage: "write scoped DeviceProfile snapshots at each offline Connection checkpoint"},
		&cli.BoolFlag{Name: "incremental-http", Usage: "opt HTTP/1 with observed TCP handshake into bounded transaction-time decoding; other protocols remain completion-only", Sources: cli.EnvVars("NC_INCREMENTAL_HTTP")},
		&cli.BoolFlag{Name: "local-reassembly-page-loss", Usage: "continue offline or live capture when the TCP page budget refuses an allocation; omit application decoding on affected flows and exit 2"},
		&cli.BoolFlag{Name: "local-retained-payload-loss", Usage: "continue offline or live capture when the TCP payload budget refuses an allocation; qualify incomplete reconstruction and exit 2"},
		&cli.BoolFlag{Name: "local-completion-state-loss", Usage: "continue offline capture after an application completion working-state refusal and exit 2 for partial coverage; TCP connection-pool exhaustion still fails capture"},
		&cli.DurationFlag{Name: "connection-snapshot-interval", Usage: "flush changed connections at capture-time intervals (e.g. 2s) during file or live capture"},
		&cli.BoolFlag{Name: "connection-snapshot-strict", Usage: "live capture: write interval snapshots only at the boundaries an offline replay has, instead of also after 50ms of silence"},
		&cli.Uint64Flag{Name: "connection-snapshot-packets", Usage: "flush changed offline connections after each N admitted packets instead of a time interval"},
		&cli.IntFlag{Name: "connection-prefix", Usage: "record the first N packets (at most 64) of each Connection observation"},
		&cli.BoolFlag{Name: "connection-statistics", Usage: "add bounded size, gap, burst and idle statistics to Connection records"},
		&cli.BoolFlag{Name: "connection-v09-context", Usage: "attach causal L2/ARP, DNS lexical and peer-history summaries to Connection records", Sources: cli.EnvVars("NC_CONNECTION_V09_CONTEXT")},
		&cli.BoolFlag{Name: "ml-features", Usage: "stream versioned Connection ML feature JSONL as records are written", Sources: cli.EnvVars("NC_ML_FEATURES")},
		&cli.StringFlag{Name: "ml-schema", Value: "v0.8", Usage: "ML feature schema: v0.8 or v0.9", Sources: cli.EnvVars("NC_ML_SCHEMA")},
		&cli.BoolFlag{Name: "ml-features-named", Usage: "include feature names and a name-to-value map in ML feature JSONL", Sources: cli.EnvVars("NC_ML_FEATURES_NAMED")},
		&cli.StringFlag{Name: "ml-features-out", Usage: "ML feature JSONL path (default <out>/ml-features.jsonl; .gz compresses; - writes stdout)", Sources: cli.EnvVars("NC_ML_FEATURES_OUT")},
		&cli.StringFlag{Name: "observation-profile", Usage: "numerical: write only allowlisted Connection fields with run-scoped pseudonyms"},
		&cli.BoolFlag{Name: "capture-time-idle-expiry", Usage: "expire offline TCP state at monotonic packet-time watermarks (one-second capture-time maintenance); EOF flushes remaining state", Sources: cli.EnvVars("NC_CAPTURE_TIME_IDLE_EXPIRY")},
		&cli.Int64Flag{
			Name: "max-retained-tcp-state-bytes", Value: defaults.MaxRetainedTCPStateBytes,
			Usage:   "shared TCP connection, parser and backing-reader materialization credits (0 = unlimited; excludes RSS); exhaustion aborts capture",
			Sources: cli.EnvVars("NC_MAX_RETAINED_TCP_STATE_BYTES"),
			Action: func(_ context.Context, _ *cli.Command, value int64) error {
				if value < 0 {
					return fmt.Errorf("max-retained-tcp-state-bytes cannot be negative")
				}
				return nil
			},
		},
		&cli.StringFlag{Name: "link-profiles", Usage: "path to explicit interface/bus/device profile JSON (maximum 64 KiB; no device model inference)", Sources: cli.EnvVars("NC_LINK_PROFILES")},
		&cli.Int64Flag{
			Name: "max-aggregate-state-bytes", Value: defaults.MaxAggregateStateBytes,
			Usage:   "resident encoded aggregate state, datagrams and deduplication keys; excess spills to private scratch storage (default 1 GiB, 0 = in-memory; excludes decoded records, SQLite cache and RSS). Scratch files default to the OS temporary directory",
			Sources: cli.EnvVars("NC_MAX_AGGREGATE_STATE_BYTES"),
			Action: func(_ context.Context, _ *cli.Command, value int64) error {
				if value < 0 {
					return fmt.Errorf("max-aggregate-state-bytes cannot be negative")
				}
				return nil
			},
		},
		&cli.StringFlag{
			Name:    "aggregate-scratch-dir",
			Usage:   "directory for private aggregate SQLite scratch files (default: OS temporary directory)",
			Sources: cli.EnvVars("NC_AGGREGATE_SCRATCH_DIR"),
		},
		&cli.IntFlag{
			Name:    "compression-block-size",
			Value:   defaults.CompressionBlockSize,
			Usage:   "block size used for parallel compression",
			Sources: cli.EnvVars("NC_COMPRESSION_BLOCK_SIZE"),
		},
		&cli.StringFlag{
			Name:    "compression-level",
			Value:   "default",
			Usage:   "level of compression",
			Sources: cli.EnvVars("NC_COMPRESSION_LEVEL"),
		},
		&cli.StringFlag{
			Name:    "http",
			Value:   "",
			Usage:   "opt in to the web UI and keep running after analysis; disabled by default outside service mode",
			Sources: cli.EnvVars("NC_HTTP"),
		},
		&cli.StringFlag{
			Name:    "http-assets",
			Usage:   "path to custom frontend assets (for development)",
			Sources: cli.EnvVars("NC_HTTP_ASSETS"),
		},
		&cli.BoolFlag{
			Name:    "service",
			Usage:   "run in service mode for multi-file upload and analysis",
			Sources: cli.EnvVars("NC_SERVICE"),
		},
		&cli.StringFlag{
			Name:    "service-data-dir",
			Usage:   "directory for service mode uploads and results (default: auto-detect)",
			Sources: cli.EnvVars("NC_SERVICE_DATA_DIR"),
		},
		&cli.StringFlag{
			Name:    "service-preload-dir",
			Usage:   "directory containing PCAPs to preload (default: <service-data-dir>/pcaps)",
			Sources: cli.EnvVars("NC_SERVICE_PRELOAD_DIR"),
		},
		&cli.Int64Flag{
			Name:    "service-max-file-size",
			Value:   100 * 1024 * 1024,
			Usage:   "maximum upload file size in bytes for service mode",
			Sources: cli.EnvVars("NC_SERVICE_MAX_FILE_SIZE"),
		},
		&cli.IntFlag{
			Name:    "service-max-per-hour",
			Value:   10,
			Usage:   "maximum analyses per IP per hour in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_PER_HOUR"),
		},
		&cli.IntFlag{
			Name:    "service-max-active-per-visitor",
			Value:   5,
			Usage:   "maximum queued or running analyses per visitor in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_ACTIVE_PER_VISITOR"),
		},
		&cli.IntFlag{
			Name:    "service-max-active",
			Value:   50,
			Usage:   "maximum queued or running analyses of all visitors in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_ACTIVE"),
		},
		&cli.DurationFlag{
			Name:    "service-analysis-timeout",
			Value:   30 * time.Minute,
			Usage:   "maximum time for decoding a visitor's capture, and again for its detection rules, in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_ANALYSIS_TIMEOUT"),
		},
		&cli.Int64Flag{
			Name:    "service-max-extracted-bytes",
			Value:   512 << 20,
			Usage:   "maximum bytes of files extracted from one visitor capture in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_EXTRACTED_BYTES"),
		},
		&cli.IntFlag{
			Name:    "service-max-extracted-files",
			Value:   50000,
			Usage:   "maximum number of files extracted from one visitor capture in service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_EXTRACTED_FILES"),
		},
		&cli.DurationFlag{
			Name:    "service-issue-retention",
			Value:   30 * 24 * time.Hour,
			Usage:   "time to keep captures that visitors reported in service mode",
			Sources: cli.EnvVars("NC_SERVICE_ISSUE_RETENTION"),
		},
		&cli.IntFlag{
			Name:    "service-expiry",
			Value:   60,
			Usage:   "session expiry time in minutes for service mode",
			Sources: cli.EnvVars("NC_SERVICE_EXPIRY"),
		},
		&cli.IntFlag{
			Name:    "service-cleanup",
			Value:   10,
			Usage:   "cleanup check interval in minutes for service mode",
			Sources: cli.EnvVars("NC_SERVICE_CLEANUP"),
		},
		&cli.Int64Flag{
			Name:    "service-max-storage",
			Value:   10 * 1024 * 1024 * 1024,
			Usage:   "maximum total size of visitor files in bytes for service mode; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_STORAGE"),
		},
		&cli.Int64Flag{
			Name:    "service-max-issue-storage",
			Value:   2 * 1024 * 1024 * 1024,
			Usage:   "maximum total size of issue reports in bytes for service mode, separate from service-max-storage; 0 = unlimited",
			Sources: cli.EnvVars("NC_SERVICE_MAX_ISSUE_STORAGE"),
		},
		&cli.IntFlag{
			Name:    "service-preload-largest-n",
			Value:   20,
			Usage:   "load only the N largest files from pcaps folder; 0 = all files",
			Sources: cli.EnvVars("NC_SERVICE_PRELOAD_LARGEST_N"),
		},
		&cli.BoolFlag{
			Name:    "service-enforce-max-size-preload",
			Usage:   "enforce service max file size for preloaded pcaps in pcaps folder",
			Sources: cli.EnvVars("NC_SERVICE_ENFORCE_MAX_SIZE_PRELOAD"),
		},
		&cli.StringFlag{
			Name:    "filter",
			Usage:   "filter audit records using an expr-lang expression (e.g., 'DstPort == 443')",
			Sources: cli.EnvVars("NC_FILTER"),
		},
		&cli.StringFlag{
			Name:    "rules",
			Usage:   "rules file or directory (YAML), or embedded; file captures replay them after capture and need protobuf output",
			Sources: cli.EnvVars("NC_RULES"),
		},
		&cli.StringFlag{
			Name:    "approved-workstations",
			Usage:   "path to a file listing approved engineering-workstation IPs (one per line, or 'name,ip' CSV) for the IsApprovedWorkstation() rule helper",
			Sources: cli.EnvVars("NC_APPROVED_WORKSTATIONS"),
		},
		&cli.BoolFlag{
			Name:    "dev",
			Usage:   "development mode: use current binary instead of 'net' for job execution",
			Sources: cli.EnvVars("NC_DEV"),
		},
		// Protobuf schema-aware decoding flags
		&cli.StringSliceFlag{
			Name:    "proto-paths",
			Usage:   "load .proto schemas (repeatable); use --proto-message-types for schema decoding or include Protobuf explicitly for generic wire fields",
			Sources: cli.EnvVars("NC_PROTO_PATHS"),
		},
		&cli.BoolFlag{
			Name:    "proto-show-alternatives",
			Usage:   "show alternative type interpretations for unknown protobuf fields",
			Sources: cli.EnvVars("NC_PROTO_SHOW_ALTERNATIVES"),
		},
		&cli.StringSliceFlag{
			Name:    "proto-message-types",
			Usage:   "port-to-message-type mappings (format: port:package.MessageType, can be specified multiple times)",
			Sources: cli.EnvVars("NC_PROTO_MESSAGE_TYPES"),
		},
	}, behaviorcommand.Flags()...)
}
