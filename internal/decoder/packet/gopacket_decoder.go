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

// Package packet Package decoder implements decoders to transform network packets into protocol buffers for various protocols
package packet

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dreadl0ck/netcap/internal/linkaudit"
	"github.com/dreadl0ck/netcap/internal/packetview"

	"github.com/davecgh/go-spew/spew"
	"github.com/gogo/protobuf/proto"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/pkg/errors"
	"go.uber.org/zap"

	"github.com/dreadl0ck/netcap"
	"github.com/dreadl0ck/netcap/internal/decoder/config"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/sipaudit"
	"github.com/dreadl0ck/netcap/types"
)

// contains all available gopacket decoders.
var defaultGoPacketDecoders []*GoPacketDecoder

type (
	// goPacketDecoderHandler is the handler function for a layer decoder.
	goPacketDecoderHandler = func(layer gopacket.Layer, timestamp int64) proto.Message

	// GoPacketDecoder represents an decoder for the gopacket.Layer type
	// this structure has an optimized field order to avoid excessive padding.
	GoPacketDecoder struct {
		// used to keep track of the number of generated audit records
		numRecords  int64
		Description string
		Layer       gopacket.LayerType
		Handler     goPacketDecoderHandler

		writer netio.AuditRecordWriter
		Type   types.Type
		export bool
	}
)

func (dec *GoPacketDecoder) PostInitFunc() error {
	return nil
}

func (dec *GoPacketDecoder) DeInitFunc() error {
	return nil
}

func (dec *GoPacketDecoder) GetName() string {
	return dec.Type.String()
}

func (dec *GoPacketDecoder) SetWriter(writer netio.AuditRecordWriter) {
	dec.writer = writer
	if config.Instance != nil {
		dec.writer = netio.ObserveWriter(writer, config.Instance.RecordObserver)
	}
}

func (dec *GoPacketDecoder) GetWriter() netio.AuditRecordWriter {
	return dec.writer
}

func (dec *GoPacketDecoder) GetType() types.Type {
	return dec.Type
}

func (dec *GoPacketDecoder) GetDescription() string {
	return dec.Description
}

func (dec *GoPacketDecoder) NumRecords() int64 {
	return dec.numRecords
}

// InitGoPacketDecoders initializes all gopacket decoders.
func InitGoPacketDecoders(c *config.Config) (decoders map[gopacket.LayerType][]*GoPacketDecoder, err error) {
	decoders = map[gopacket.LayerType][]*GoPacketDecoder{}
	dnsTx.Reset()
	sipaudit.Media.Reset()

	active, err := decoderutils.SelectDecoders(defaultGoPacketDecoders, c.IncludeDecoders, c.ExcludeDecoders, func(d *GoPacketDecoder) string {
		return d.selectionName()
	}, ErrInvalidDecoder)
	if err != nil {
		return nil, err
	}

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)

	// initialize decoders
	for _, definition := range active {
		e := &GoPacketDecoder{Layer: definition.Layer, Type: definition.Type, Handler: definition.Handler, Description: definition.Description}

		wg.Add(1)

		go func(dec *GoPacketDecoder) {
			filename := dec.AuditFileBase()

			// hookup writer - use shared writer to handle the case where
			// the same decoder type is also registered as a stream decoder
			dec.SetWriter(netio.GetSharedAuditRecordWriter(&netio.WriterConfig{
				UnixSocket: c.UnixSocket,
				CSV:        c.CSV,
				Encode:     c.Encode,
				Label:      c.Label,
				Proto:      c.Proto,
				JSON:       c.JSON,
				Chan:       c.Chan,
				Null:       c.Null,
				Elastic:    c.Elastic,
				ElasticConfig: netio.ElasticConfig{
					ElasticAddrs:   c.ElasticAddrs,
					ElasticUser:    c.ElasticUser,
					ElasticPass:    c.ElasticPass,
					KibanaEndpoint: c.KibanaEndpoint,
					BulkSize:       c.BulkSizeGoPacket,
				},
				Name:                 filename,
				Buffer:               c.Buffer,
				Compress:             c.Compression,
				Out:                  c.Out,
				MemBufferSize:        c.MemBufferSize,
				Source:               c.Source,
				Version:              netcap.Version,
				IncludesPayloads:     c.IncludePayloads,
				StartTime:            time.Now(),
				CompressionBlockSize: c.CompressionBlockSize,
				CompressionLevel:     c.CompressionLevel,
				PerfTracker:          c.PerfTracker,
				LabelManager:         c.LabelManager,
			}))

			// write netcap header
			errInit := dec.writer.WriteHeader(dec.Type)
			if errInit != nil {
				log.Fatal(errors.Wrap(errInit, "failed to write header for audit record "+dec.Type.String()))
			}

			// export metrics?
			dec.export = c.ExportMetrics

			// add to gopacket decoders map
			mu.Lock()
			decoders[dec.Layer] = append(decoders[dec.Layer], dec)
			mu.Unlock()

			wg.Done()
		}(e)
	}

	wg.Wait()
	decoderLog.Info("initialized gopacket decoders", zap.Int("total", len(decoders)))

	return decoders, nil
}

// AuditFileBase is the audit file name, without suffix, this decoder writes.
// Names that differ from the record type must be listed in internal/auditname.
func (dec *GoPacketDecoder) AuditFileBase() string {
	switch dec.Type {
	case types.Type_NC_PTPv2, types.Type_NC_SampledValues:
		return dec.selectionName()
	case types.Type_NC_OSPFv2:
		return "OSPFv2"
	case types.Type_NC_OSPFv3:
		return "OSPFv3"
	case types.Type_NC_ENIP:
		return "ENIP"
	case types.Type_NC_GTP:
		return "GTP"
	}
	return dec.Layer.String()
}

func (dec *GoPacketDecoder) selectionName() string {
	switch dec.Type {
	case types.Type_NC_PTPv2:
		return "PTPv2"
	case types.Type_NC_SampledValues:
		return "SampledValues"
	}
	return dec.Layer.String()
}

// newGoPacketDecoder returns a new GoPacketDecoder instance and registers it.
func newGoPacketDecoder(nt types.Type, lt gopacket.LayerType, description string, handler goPacketDecoderHandler) *GoPacketDecoder {
	d := &GoPacketDecoder{
		Layer:       lt,
		Handler:     handler,
		Type:        nt,
		Description: description,
	}
	defaultGoPacketDecoders = append(defaultGoPacketDecoders, d)
	return d
}

// Decode is called for each layer
// this calls the handler function of the decoder
// and writes the serialized protobuf into the data pipe.
func (dec *GoPacketDecoder) Decode(ctx *types.PacketContext, p gopacket.Packet, l gopacket.Layer) error {
	if (dec.Type == types.Type_NC_DNS || dec.Type == types.Type_NC_SIP) && p.Layer(layers.LayerTypeTCP) != nil {
		return nil // The stream producer owns TCP framing and emits each DNS message once.
	}
	record := dec.Handler(l, p.Metadata().Timestamp.UnixNano())
	if record != nil {
		if dns, ok := record.(*types.DNS); ok {
			qualifyDNSRecord(dns, p)
		}
		if wireless, ok := record.(*types.Dot11); ok {
			check := linkaudit.FrameCheckInfo(p.Metadata().CaptureInfo)
			wireless.FCSKnown, wireless.FCSPresent = check.Known, check.Present
		}
		if ppp, ok := record.(*types.PPP); ok {
			// gopacket reports any 0xff03 address/control prefix as a PPTP
			// header, and every HDLC-framed PPP link carries one.
			ppp.HasPPTPHeader = pptpCarries(p, l)
		}
		if usb, ok := record.(*types.USB); ok {
			for _, item := range p.Metadata().CaptureInfo.AncillaryData {
				if metadata, ok := item.(*linkaudit.USBMetadata); ok {
					usb.Fields = metadata.Fields
				}
			}
		}

		if ctx != nil {
			switch dec.Type {
			case types.Type_NC_PTPv2, types.Type_NC_GOOSE, types.Type_NC_SampledValues, types.Type_NC_OPCUAPubSub:
				// These records can travel directly over Ethernet, with no IP endpoints.
				v := *ctx
				if link := p.LinkLayer(); link != nil {
					flow := link.LinkFlow()
					v.SrcMAC, v.DstMAC = flow.Src().String(), flow.Dst().String()
				}
				ctx = &v
			}
			types.AttachProtocolEvidence(record, ctx.Evidence)
			// assert to audit record
			if auditRecord, ok := record.(types.AuditRecord); ok {
				auditRecord.SetPacketContext(ctx)
			} else {
				fmt.Printf("type: %#v\n", record)
				log.Fatal("type does not implement the types.AuditRecord interface")
			}
			if d, ok := record.(*types.DNS); ok {
				dnsTx.ObserveScoped(d, packetview.Scope(p))
			}
		}

		if s, ok := record.(*types.SIP); ok {
			s.NetworkScope = packetview.Scope(p)
			s.Transport = "UDP"
			sipaudit.Analyze(s)
			if !conf.IncludePayloads {
				s.Body = nil
			}
		}

		recordForCounts := record
		if conf.ObservationProfile == ProfileNumerical {
			record = numericalPacketRecord(record, conf.PseudonymKey)
			if record == nil {
				return fmt.Errorf("numerical profile does not support %s", dec.Type)
			}
		}
		atomic.AddInt64(&dec.numRecords, 1)
		var err error
		if scoped, ok := dec.writer.(interface {
			WriteScoped(proto.Message, string) error
		}); ok {
			err = scoped.WriteScoped(record, packetview.Scope(p))
		} else {
			err = dec.writer.Write(record)
		}
		if err != nil {
			return err
		}
		if conf.ProtocolRecordAccepted != nil {
			conf.ProtocolRecordAccepted(recordForCounts)
		}

		// export metrics if configured
		if dec.export {
			// assert to audit record
			if auditRecord, ok := record.(types.AuditRecord); ok {

				if conf.Debug {
					defer func() {
						if r := recover(); r != nil {
							spew.Dump(auditRecord)
							fmt.Println("recovered from panic", r)
						}
					}()
				}

				// export metrics
				auditRecord.Inc()
			} else {
				fmt.Printf("type: %#v\n", record)
				log.Fatal("type does not implement the types.AuditRecord interface")
			}
		}
	}

	return nil
}

// GetChan returns a channel to receive serialized protobuf data from the decoder.
func (cd *GoPacketDecoder) GetChan() <-chan []byte {
	if cw, ok := cd.writer.(netio.ChannelAuditRecordWriter); ok {
		return cw.GetChan()
	}

	return nil
}

// Destroy closes and flushes all writers.
func (dec *GoPacketDecoder) Destroy() (name string, size int64) {
	return dec.writer.Close(atomic.LoadInt64(&dec.numRecords))
}

// FlushCurrentState flushes the writer buffer for gopacket decoders.
// GoPacket decoders write records immediately, so there's no accumulated state to flush.
// This just ensures any buffered data is written to disk.
func (dec *GoPacketDecoder) FlushCurrentState() int64 {
	if dec.writer != nil {
		_ = dec.writer.Flush()
	}
	return 0
}
