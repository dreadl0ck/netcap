package stream

import (
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/internal/decoder"

	"github.com/dreadl0ck/netcap/internal/decoder/stream/alert"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/exploit"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/file"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/mail"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/rtp"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/secret"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/service"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/software"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/tls"
	"github.com/dreadl0ck/netcap/internal/decoder/stream/vulnerability"

	"github.com/mgutz/ansi"
	"github.com/pkg/errors"

	"github.com/dreadl0ck/netcap"
	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"

	//"github.com/dreadl0ck/netcap/internal/decoder/stream/secret"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// errInvalidAbstractDecoder occurs when an abstract decoder name is unknown during initialization.
var errInvalidAbstractDecoder = errors.New("invalid abstract decoder")

// DefaultAbstractDecoders contains decoders for custom abstractions
// that do not represent a specific network protocol.
var DefaultAbstractDecoders = []core.DecoderAPI{
	&decoder.AbstractDecoder{Name: "EtherCAT", Type: types.Type_NC_EtherCAT, Description: "EtherCAT datagrams and mailbox transfers"},
	otStreams[102], otStreams[2404], otStreams[48898],
	rtp.EventDecoder,
	file.Decoder,
	service.Decoder,
	mail.Decoder,
	// Software looks up CVEs and exploits when it flushes, so its DeInit must
	// run before exploit's closes the exploit index. Service and Mail write
	// Software in their own DeInit.
	software.Decoder,
	exploit.Decoder,
	vulnerability.Decoder,
	secret.Decoder,
	alert.Decoder,
	tls.RecordDecoder,
	tls.ClientHelloDecoder,
	tls.ServerHelloDecoder,
} // contains all available abstract decoders

// package level init.
func init() {
	// collect all names for stream decoders on startup
	for _, d := range DefaultAbstractDecoders {
		decoderutils.AllDecoderNames[d.GetName()] = struct{}{}
	}
}

// ApplyActionToAbstractDecoders can be used to run custom code for all stream decoders.
func ApplyActionToAbstractDecoders(action func(api core.DecoderAPI)) {
	for _, d := range DefaultAbstractDecoders {
		action(d)
	}
}

// ApplyActionToAbstractDecodersAsync can be used to run custom code for all gopacket decoders asynchronously.
func ApplyActionToAbstractDecodersAsync(action func(api core.DecoderAPI)) {

	// when debugging, enforce sequential processing so the logs are in order
	if Debug {
		ApplyActionToAbstractDecoders(action)
		return
	}

	wg := sync.WaitGroup{}
	for _, d := range DefaultAbstractDecoders {
		wg.Add(1)
		go func(d core.DecoderAPI) {
			action(d)
			wg.Done()
		}(d)
	}
	wg.Wait()
}

// InitAbstractDecoders initializes all stream decoders.
func InitAbstractDecoders(c *config.Config) (decoders []core.DecoderAPI, err error) {
	for _, d := range otStreams {
		d.Writer = nil
	}
	rtp.EventDecoder.Writer = nil
	tls.RecordDecoder.Writer = nil
	tls.ClientHelloDecoder.Writer = nil
	tls.ServerHelloDecoder.Writer = nil
	active, err := decoderutils.SelectDecoders(DefaultAbstractDecoders, c.IncludeDecoders, c.ExcludeDecoders, core.DecoderAPI.GetName, errInvalidAbstractDecoder)
	if err != nil {
		return nil, err
	}

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)

	// initialize decoders
	for _, d := range active {

		// reset decoder stat in case it is reinitialized at runtime.
		d.(*decoder.AbstractDecoder).NumRecordsWritten = 0

		wg.Add(1)

		func(d core.DecoderAPI) {
			writerConfig := &netio.WriterConfig{
				CSV:     c.CSV,
				Encode:  c.Encode,
				Label:   c.Label,
				Proto:   c.Proto,
				JSON:    c.JSON,
				Name:    d.GetName(),
				Type:    d.GetType(),
				Null:    c.Null,
				Elastic: c.Elastic,
				ElasticConfig: netio.ElasticConfig{
					ElasticAddrs:   c.ElasticAddrs,
					ElasticUser:    c.ElasticUser,
					ElasticPass:    c.ElasticPass,
					KibanaEndpoint: c.KibanaEndpoint,
					BulkSize:       c.BulkSizeCustom,
				},
				Buffer:               c.Buffer,
				Compress:             c.Compression,
				Out:                  c.Out,
				Chan:                 c.Chan,
				ChanSize:             c.ChanSize,
				MemBufferSize:        c.MemBufferSize,
				Source:               c.Source,
				Version:              netcap.Version,
				IncludesPayloads:     c.IncludePayloads,
				StartTime:            time.Now(),
				CompressionBlockSize: c.CompressionBlockSize,
				CompressionLevel:     c.CompressionLevel,
				PerfTracker:          c.PerfTracker,
				LabelManager:         c.LabelManager,
			}
			w := abstractAuditWriter(writerConfig)
			d.SetWriter(w)

			// call postinit func if set
			errInit := d.PostInitFunc()
			if errInit != nil {
				if c.IgnoreDecoderInitErrors {
					c.InitFailures.Record(d.GetName(), errInit)
					fmt.Println("error while initializing", d.GetName(), "abstract decoder:", ansi.Red, errInit, ansi.Reset)
				} else {
					log.Fatal(errors.Wrap(errInit, "postinit failed"))
				}
			}

			// write header
			if errInit = w.WriteHeader(d.GetType()); errInit != nil {
				log.Fatal(errors.Wrap(errInit, "failed to write header for audit record "+d.GetName()))
			}

			// append to packet decoders slice
			mu.Lock()
			decoders = append(decoders, d)
			mu.Unlock()

			wg.Done()
		}(d)
	}

	wg.Wait()

	// TODO: log to decoderLog

	return decoders, nil
}

// isAbstractDecoderLoaded checks if an abstract decoder is loaded.
//func isAbstractDecoderLoaded(name string) bool {
//	for _, e := range defaultAbstractDecoders {
//		if e.GetName() == name {
//			return true
//		}
//	}
//
//	return false
//}
