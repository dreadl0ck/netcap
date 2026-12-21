package collector

import (
	"fmt"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	decoderutils "github.com/dreadl0ck/netcap/internal/decoder/utils"
	"github.com/dreadl0ck/netcap/internal/mlfeatures"
)

func (c *Collector) openMLFeatures() error {
	dc := c.config.DecoderConfig
	if dc == nil || !dc.MLFeatures {
		return nil
	}
	schema, err := mlfeatures.NormalizeSchema(dc.MLSchema)
	if err != nil {
		return err
	}
	dc.MLSchema = schema
	if !connectionDecoderSelected(dc.IncludeDecoders, dc.ExcludeDecoders) {
		return fmt.Errorf("-ml-features requires the Connection decoder")
	}
	exp, err := mlfeatures.OpenCaptureExporter(dc.Out, dc.MLFeaturesOut, schema, dc.MLFeaturesNamed)
	if err != nil {
		return fmt.Errorf("open ML feature output: %w", err)
	}
	dc.MLExporter = exp
	return nil
}

func (c *Collector) closeMLFeatures() error {
	if c.config.DecoderConfig == nil || c.config.DecoderConfig.MLExporter == nil {
		return nil
	}
	err := c.config.DecoderConfig.MLExporter.Close()
	c.config.DecoderConfig.MLExporter = nil
	return err
}

func connectionDecoderSelected(include, exclude string) bool {
	active, err := decoderutils.SelectDecoders(packet.GetPacketDecoders(), include, exclude, packet.DecoderAPI.GetName, packet.ErrInvalidDecoder)
	if err != nil {
		return false
	}
	for _, decoder := range active {
		if decoder.GetName() == "Connection" {
			return true
		}
	}
	return false
}
