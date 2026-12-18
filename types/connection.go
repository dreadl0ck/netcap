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

package types

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/dreadl0ck/netcap/internal/encoder"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	fieldTimestampFirst       = "TimestampFirst"
	fieldLinkProto            = "LinkProto"
	fieldNetworkProto         = "NetworkProto"
	fieldTransportProto       = "TransportProto"
	fieldApplicationProto     = "ApplicationProto"
	fieldTotalSize            = "TotalSize"
	fieldAppPayloadSize       = "AppPayloadSize"
	fieldNumPackets           = "NumPackets"
	fieldCommunityID          = "CommunityID"
	fieldDuration             = "Duration"
	fieldTimestampLast        = "TimestampLast"
	fieldBytesClientToServer  = "BytesClientToServer"
	fieldBytesServerToClient  = "BytesServerToClient"
	fieldNumFINFlags          = "NumFINFlags"
	fieldNumRSTFlags          = "NumRSTFlags"
	fieldNumACKFlags          = "NumACKFlags"
	fieldNumSYNFlags          = "NumSYNFlags"
	fieldNumURGFlags          = "NumURGFlags"
	fieldNumECEFlags          = "NumECEFlags"
	fieldNumPSHFlags          = "NumPSHFlags"
	fieldNumCWRFlags          = "NumCWRFlags"
	fieldNumNSFlags           = "NumNSFlags"
	fieldMeanWindowSize       = "MeanWindowSize"
	fieldServerPortName       = "ServerPortName"
	fieldDetectedProtocolName = "DetectedProtocolName"
	fieldTcpRttNanos          = "TcpRttNanos"
	fieldTlsHandshakeNanos    = "TlsHandshakeNanos"
	fieldJa4lClient           = "Ja4lClient"
	fieldJa4lServer           = "Ja4lServer"
	fieldSynTtl               = "SynTtl"
	fieldSrcGeoLocation       = "SrcGeoLocation"
	fieldDstGeoLocation       = "DstGeoLocation"
	fieldSrcASN               = "SrcASN"
	fieldDstASN               = "DstASN"
	// fieldApplications is defined in types/ip_profile.go
)

var fieldsConnection = []string{
	fieldTimestampFirst,
	fieldLinkProto,
	fieldNetworkProto,
	fieldTransportProto,
	fieldApplicationProto,
	fieldSrcMAC,
	fieldDstMAC,
	fieldSrcIP,
	fieldSrcPort,
	fieldDstIP,
	fieldDstPort,
	fieldTotalSize,
	fieldAppPayloadSize,
	fieldNumPackets,
	//fieldCommunityID,
	fieldDuration,
	fieldTimestampLast,
	fieldBytesClientToServer,
	fieldBytesServerToClient,
	fieldNumFINFlags,
	fieldNumRSTFlags,
	fieldNumACKFlags,
	fieldNumSYNFlags,
	fieldNumURGFlags,
	fieldNumECEFlags,
	fieldNumPSHFlags,
	fieldNumCWRFlags,
	fieldNumNSFlags,
	fieldMeanWindowSize,
	fieldApplications,
	fieldServerPortName,
	fieldDetectedProtocolName,
	// JA4L timing fields
	fieldTcpRttNanos,
	fieldTlsHandshakeNanos,
	fieldJa4lClient,
	fieldJa4lServer,
	fieldSynTtl,
	// GeoIP enrichment
	fieldSrcGeoLocation,
	fieldDstGeoLocation,
	fieldSrcASN,
	fieldDstASN,
	"ObservationID",
	"SnapshotSequence",
	"CounterSemantics",
	"TotalSize64",
	"AppPayloadSize64",
	"NumPackets64",
	"LegacyCountersSaturated",
	"ObservationBoundary",
	"NetworkScope",
	"Encapsulations",
	"ReassembledDatagrams",
	"Normalization",
	"Ja4", "TorEvidence",
}

func init() {
	fieldsConnection = append(fieldsConnection, MeasurementHeaders()...)
}

// CSVHeader returns the CSV header for the audit record.
func (c *Connection) CSVHeader() []string {
	return filter(fieldsConnection)
}

// CSVRecord returns the CSV record for the audit record.
func (c *Connection) CSVRecord() []string {
	return filter(append([]string{
		formatTimestamp(c.TimestampFirst),
		c.LinkProto,
		c.NetworkProto,
		c.TransportProto,
		c.ApplicationProto,
		c.SrcMAC,
		c.DstMAC,
		c.SrcIP,
		c.SrcPort,
		c.DstIP,
		c.DstPort,
		formatInt32(c.TotalSize),
		formatInt32(c.AppPayloadSize),
		formatInt32(c.NumPackets),
		//c.CommunityID,
		formatInt64(c.Duration),
		formatTimestamp(c.TimestampLast),
		formatInt64(c.BytesClientToServer),
		formatInt64(c.BytesServerToClient),
		formatInt32(c.NumFINFlags),
		formatInt32(c.NumRSTFlags),
		formatInt32(c.NumACKFlags),
		formatInt32(c.NumSYNFlags),
		formatInt32(c.NumURGFlags),
		formatInt32(c.NumECEFlags),
		formatInt32(c.NumPSHFlags),
		formatInt32(c.NumCWRFlags),
		formatInt32(c.NumNSFlags),
		formatInt32(c.MeanWindowSize),
		join(c.Applications...),
		c.ServerPortName,
		c.DetectedProtocolName,
		// JA4L timing fields
		formatInt64(c.TcpRttNanos),
		formatInt64(c.TlsHandshakeNanos),
		c.Ja4LClient,
		c.Ja4LServer,
		formatInt32(c.SynTtl),
		// GeoIP enrichment
		c.SrcGeoLocation,
		c.DstGeoLocation,
		c.SrcASN,
		c.DstASN,
		c.ObservationID,
		strconv.FormatUint(c.SnapshotSequence, 10),
		c.CounterSemantics,
		formatInt64(c.TotalSize64),
		formatInt64(c.AppPayloadSize64),
		formatInt64(c.NumPackets64),
		strconv.FormatBool(c.LegacyCountersSaturated),
		c.ObservationBoundary,
		c.NetworkScope,
		c.encapsulationsJSON(),
		strconv.FormatUint(c.ReassembledDatagrams, 10),
		c.Normalization,
		c.Ja4, c.TorEvidence,
	}, c.measurementCSV()...))
}

func (c *Connection) measurementCSV() []string {
	return c.MeasurementCells(func(_ string, v int64) string { return formatInt64(v) }, func(_ string, s string) string { return s })
}

func (c *Connection) encapsulationsJSON() string {
	if len(c.Encapsulations) == 0 {
		return ""
	}
	data, _ := json.Marshal(c.Encapsulations)
	return string(data)
}

// Time returns the timestamp associated with the audit record.
func (c *Connection) Time() int64 {
	return c.TimestampFirst
}

// JSON returns the JSON representation of the audit record.
func (c *Connection) JSON() (string, error) {
	// convert unix timestamp from nano to millisecond precision for elastic
	copy := *c
	copy.TimestampFirst /= int64(time.Millisecond)
	copy.TimestampLast /= int64(time.Millisecond)

	return jsonMarshaler.MarshalToString(&copy)
}

var (
	connectionsMetric = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: strings.ToLower(Type_NC_Connection.String()),
			Help: Type_NC_Connection.String() + " audit records",
		},
		fieldsConnectionMetrics,
	)
	connTotalSize = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    strings.ToLower(Type_NC_Connection.String()) + "_size",
			Help:    Type_NC_Connection.String() + " payload entropy",
			Buckets: prometheus.LinearBuckets(20, 5, 5),
		},
		[]string{"SrcMAC", "DstMAC"},
	)
	connAppPayloadSize = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    strings.ToLower(Type_NC_Connection.String()) + "_payload_size",
			Help:    Type_NC_Connection.String() + " payload sizes",
			Buckets: prometheus.LinearBuckets(20, 5, 5),
		},
		[]string{"SrcMAC", "DstMAC"},
	)
	connNumPackets = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    strings.ToLower(Type_NC_Connection.String()) + "_numpackets",
			Help:    Type_NC_Connection.String() + " payload sizes",
			Buckets: prometheus.LinearBuckets(20, 5, 5),
		},
		[]string{"SrcMAC", "DstMAC"},
	)
	connDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    strings.ToLower(Type_NC_Connection.String()) + "_duration",
			Help:    Type_NC_Connection.String() + " payload sizes",
			Buckets: prometheus.LinearBuckets(20, 5, 5),
		},
		[]string{"SrcMAC", "DstMAC"},
	)
)

var fieldsConnectionMetrics = []string{
	fieldLinkProto,
	fieldNetworkProto,
	fieldTransportProto,
	fieldApplicationProto,
	fieldSrcMAC,
	fieldDstMAC,
	fieldSrcIP,
	fieldSrcPort,
	fieldDstIP,
	fieldDstPort,
}

func (c *Connection) metricValues() []string {
	return []string{
		c.LinkProto,
		c.NetworkProto,
		c.TransportProto,
		c.ApplicationProto,
		c.SrcMAC,
		c.DstMAC,
		c.SrcIP,
		c.SrcPort,
		c.DstIP,
		c.DstPort,
	}
}

// Inc increments the metrics for the audit record.
func (c *Connection) Inc() {
	connectionsMetric.WithLabelValues(c.metricValues()...).Inc()
	connTotalSize.WithLabelValues(c.SrcMAC, c.DstMAC).Observe(float64(c.TotalSize))
	connAppPayloadSize.WithLabelValues(c.SrcMAC, c.DstMAC).Observe(float64(c.AppPayloadSize))
	connNumPackets.WithLabelValues(c.SrcMAC, c.DstMAC).Observe(float64(c.NumPackets))
	connDuration.WithLabelValues(c.SrcMAC, c.DstMAC).Observe(float64(c.Duration))
}

// SetPacketContext sets the associated packet context for the audit record.
func (c *Connection) SetPacketContext(*PacketContext) {}

// Src returns the source address of the audit record.
func (c *Connection) Src() string {
	return c.SrcIP
}

// Dst returns the destination address of the audit record.
func (c *Connection) Dst() string {
	return c.DstIP
}

var connectionEncoder = encoder.NewValueEncoder()

// Encode will encode categorical values and normalize according to configuration
func (c *Connection) Encode() []string {
	return filter(append([]string{
		connectionEncoder.Int64(fieldTimestampFirst, c.TimestampFirst),
		connectionEncoder.String(fieldLinkProto, c.LinkProto),
		connectionEncoder.String(fieldNetworkProto, c.NetworkProto),
		connectionEncoder.String(fieldTransportProto, c.TransportProto),
		connectionEncoder.String(fieldApplicationProto, c.ApplicationProto),
		connectionEncoder.Uint64(fieldSrcMAC, macToUint64(c.SrcMAC)),
		connectionEncoder.Uint64(fieldDstMAC, macToUint64(c.DstMAC)),
		connectionEncoder.Int64(fieldSrcIP, ipToInt64(c.SrcIP)),
		connectionEncoder.Int(fieldSrcPort, portToInt(c.SrcPort)),
		connectionEncoder.Int64(fieldDstIP, ipToInt64(c.DstIP)),
		connectionEncoder.Int(fieldDstPort, portToInt(c.DstPort)),
		connectionEncoder.Int32(fieldTotalSize, c.TotalSize),
		connectionEncoder.Int32(fieldAppPayloadSize, c.AppPayloadSize),
		connectionEncoder.Int32(fieldNumPackets, c.NumPackets),
		//connectionEncoder.String(fieldCommunityID, c.CommunityID),
		connectionEncoder.Int64(fieldDuration, c.Duration),
		connectionEncoder.Int64(fieldTimestampLast, c.TimestampLast),
		connectionEncoder.Int64(fieldBytesClientToServer, c.BytesClientToServer),
		connectionEncoder.Int64(fieldBytesServerToClient, c.BytesServerToClient),
		connectionEncoder.Int32(fieldNumFINFlags, c.NumFINFlags),
		connectionEncoder.Int32(fieldNumRSTFlags, c.NumRSTFlags),
		connectionEncoder.Int32(fieldNumACKFlags, c.NumACKFlags),
		connectionEncoder.Int32(fieldNumSYNFlags, c.NumSYNFlags),
		connectionEncoder.Int32(fieldNumURGFlags, c.NumURGFlags),
		connectionEncoder.Int32(fieldNumECEFlags, c.NumECEFlags),
		connectionEncoder.Int32(fieldNumPSHFlags, c.NumPSHFlags),
		connectionEncoder.Int32(fieldNumCWRFlags, c.NumCWRFlags),
		connectionEncoder.Int32(fieldNumNSFlags, c.NumNSFlags),
		connectionEncoder.Int32(fieldMeanWindowSize, c.MeanWindowSize),
		connectionEncoder.String(fieldApplications, join(c.Applications...)),
		connectionEncoder.String(fieldServerPortName, c.ServerPortName),
		connectionEncoder.String(fieldDetectedProtocolName, c.DetectedProtocolName),
		connectionEncoder.Int64(fieldTcpRttNanos, c.TcpRttNanos),
		connectionEncoder.Int64(fieldTlsHandshakeNanos, c.TlsHandshakeNanos),
		connectionEncoder.String(fieldJa4lClient, c.Ja4LClient),
		connectionEncoder.String(fieldJa4lServer, c.Ja4LServer),
		connectionEncoder.Int32(fieldSynTtl, c.SynTtl),
		connectionEncoder.String(fieldSrcGeoLocation, c.SrcGeoLocation),
		connectionEncoder.String(fieldDstGeoLocation, c.DstGeoLocation),
		connectionEncoder.String(fieldSrcASN, c.SrcASN),
		connectionEncoder.String(fieldDstASN, c.DstASN),
		connectionEncoder.String("ObservationID", c.ObservationID),
		connectionEncoder.Uint64("SnapshotSequence", c.SnapshotSequence),
		connectionEncoder.String("CounterSemantics", c.CounterSemantics),
		connectionEncoder.Int64("TotalSize64", c.TotalSize64),
		connectionEncoder.Int64("AppPayloadSize64", c.AppPayloadSize64),
		connectionEncoder.Int64("NumPackets64", c.NumPackets64),
		connectionEncoder.Bool(c.LegacyCountersSaturated),
		connectionEncoder.String("ObservationBoundary", c.ObservationBoundary),
		connectionEncoder.String("NetworkScope", c.NetworkScope),
		connectionEncoder.String("Encapsulations", c.encapsulationsJSON()),
		connectionEncoder.Uint64("ReassembledDatagrams", c.ReassembledDatagrams),
		connectionEncoder.String("Normalization", c.Normalization),
		connectionEncoder.String("Ja4", c.Ja4),
		connectionEncoder.String("TorEvidence", c.TorEvidence),
	}, c.measurementEncoded()...))
}

func (c *Connection) measurementEncoded() []string {
	return c.MeasurementCells(connectionEncoder.Int64, connectionEncoder.String)
}

// Analyze will invoke the configured analyzer for the audit record and return a score.
func (c *Connection) Analyze() {

}

// NetcapType returns the type of the current audit record
func (c *Connection) NetcapType() Type {
	return Type_NC_Connection
}
