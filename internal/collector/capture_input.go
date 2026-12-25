package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/packet"
	"github.com/dreadl0ck/netcap/internal/tlsdecrypt"
)

// CaptureInputReport describes input coverage independently of audit counts.
// Issues is bounded; counters include every occurrence, even after it fills.
type CaptureInputReport struct {
	SourcePacketRecords  uint64 `json:"sourcePacketRecords"`
	NormalizedTimestamps int64  `json:"normalizedTimestamps,omitempty"`
	MissingTimestamps    int64  `json:"missingTimestamps,omitempty"`
	Format               string `json:"format"`
	Status               string `json:"status"`
	ReachedEOF           bool   `json:"reachedEOF"`
	CountedPackets       int64  `json:"countedPackets"`
	ProcessedPackets     int64  `json:"processedPackets"`
	SkippedRecords       int64  `json:"skippedRecords"`
	ReadErrors           int64  `json:"readErrors"`
	LinkErrors           int64  `json:"linkErrors"`
	DecodeErrors         int64  `json:"decodeErrors"`
	Unsupported          int64  `json:"unsupportedPackets"`
	SnaplenOverrides     int64  `json:"snaplenOverrides"`
	SnapshotTruncated    int64  `json:"snapshotTruncatedPackets"`
	// BPFFilter admitted only matching packets; the others are BPFExcluded.
	BPFFilter   string `json:"bpfFilter,omitempty"`
	BPFExcluded int64  `json:"bpfExcludedPackets,omitempty"`
	// OrigLenRaised counts records whose captured length exceeded the
	// recorded original length; origlen was raised to the captured length.
	OrigLenRaised int64 `json:"origLenRaisedPackets,omitempty"`
	// Finalized is set when the report is rewritten after capture cleanup
	// closed every writer; a run that crashed during cleanup lacks it.
	Finalized bool                `json:"finalized,omitempty"`
	Issues    []CaptureInputIssue `json:"issues,omitempty"`
	// toleratedTrailingSnapshotEOF is set when --allow-partial-input accepts a
	// single snapshot-truncated final packet at EOF after a complete prefix.
	toleratedTrailingSnapshotEOF bool
}

type CaptureInputIssue struct {
	Ordinal     uint64 `json:"packetOrdinal,omitempty,string"`
	Offset      int64  `json:"offset"`
	Kind        string `json:"kind"`
	Reason      string `json:"reason"`
	Recoverable bool   `json:"recoverable"`
}

type CaptureInputError struct{ Report CaptureInputReport }

type localReassemblyCoverageError struct{ cause error }

func (e *localReassemblyCoverageError) Error() string {
	return "partial TCP reassembly: " + e.cause.Error()
}
func (e *localReassemblyCoverageError) Unwrap() error { return e.cause }
func (e *localReassemblyCoverageError) ExitCode() int { return 2 }

func (c *Collector) recordLocalReassemblyLoss(err error) {
	coverage := &localReassemblyCoverageError{cause: err}
	c.reassemblyCoverageError = errors.Join(c.reassemblyCoverageError, coverage)
	c.captureCoverageError = errors.Join(c.captureCoverageError, coverage)
}

func (e *CaptureInputError) ExitCode() int {
	if e.Report.Status == "unsupported" {
		return 3
	}
	if e.Report.Status == "partial" {
		return 2
	}
	return 1
}

func (e *CaptureInputError) Error() string {
	message := fmt.Sprintf("capture input %s: processed=%d skipped=%d read-errors=%d link-errors=%d decode-errors=%d unsupported=%d snapshot-truncated=%d", e.Report.Status, e.Report.ProcessedPackets, e.Report.SkippedRecords, e.Report.ReadErrors, e.Report.LinkErrors, e.Report.DecodeErrors, e.Report.Unsupported, e.Report.SnapshotTruncated)
	if len(e.Report.Issues) > 0 {
		// Name an issue that set the status; decode errors never do.
		issue := e.Report.Issues[0]
		found := false
		for _, candidate := range e.Report.Issues {
			if candidate.Kind == "decode" || candidate.Kind == "timestamp-unavailable" {
				continue
			}
			if !found || candidate.Offset < issue.Offset {
				issue, found = candidate, true
			}
		}
		message += fmt.Sprintf("; %s at offset %d: %s", issue.Kind, issue.Offset, issue.Reason)
	}
	return message
}

func (r *CaptureInputReport) issue(offset int64, kind, reason string, recoverable bool, ordinal ...uint64) {
	item := CaptureInputIssue{Offset: offset, Kind: kind, Reason: reason, Recoverable: recoverable}
	if len(ordinal) > 0 {
		item.Ordinal = ordinal[0]
	}
	if len(r.Issues) < 16 {
		r.Issues = append(r.Issues, item)
		return
	}
	// Malformed protocol packets never set the status. When they fill the
	// list, the first issue that does (link, read) replaces the last of them,
	// so the report names why the input is partial.
	if kind == "decode" || kind == "timestamp-unavailable" {
		return
	}
	for i := len(r.Issues) - 1; i >= 0; i-- {
		if k := r.Issues[i].Kind; k == "decode" || k == "timestamp-unavailable" {
			r.Issues[i] = item
			return
		}
	}
}

func (r *CaptureInputReport) result() error {
	r.Status = "complete"
	if !r.ReachedEOF {
		r.Status = "stopped"
	}
	if r.SnapshotTruncated > 0 && !r.toleratedTrailingSnapshotEOF {
		r.Status = "partial"
	}
	if r.Unsupported > 0 {
		r.Status = "unsupported"
	}
	if r.ReadErrors > 0 || r.LinkErrors > 0 {
		r.Status = "partial"
		if r.ProcessedPackets == 0 {
			r.Status = "error"
		}
	}
	if r.Status == "partial" || r.Status == "unsupported" || r.Status == "error" {
		return &CaptureInputError{Report: *r}
	}
	return nil
}

func openCaptureInput(path string, ng bool, mergeSections ...bool) (captureReader, *os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	var r captureReader
	if ng {
		r, err = newBoundedNGReader(f)
		if reader, ok := r.(*scopedNgReader); err == nil && ok && reader != nil && len(mergeSections) > 0 {
			reader.mergeSections = mergeSections[0]
		}
	} else {
		r, err = newBoundedPCAPReader(f)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, enhancePcapError(path, err)
	}
	return r, f, nil
}

// Both passes use this loop. Only a fully consumed, length-delimited bad record
// is skipped. A short header/payload, oversize PCAP record or conflicting block
// trailer stops at the valid prefix, without searching bytes for another header.
func truncatedTrailingEOF(err error) bool {
	var readErr *captureReadError
	if !errors.As(err, &readErr) || readErr.Recoverable {
		return false
	}
	return strings.Contains(readErr.Reason, "EOF")
}

// tolerateTrailingSnapshotEOF accepts a single snapshot-truncated final packet
// at EOF after at least one complete packet. Mid-capture truncation, multiple
// truncated packets, a one-packet capture, read errors and link errors stay strict.
func tolerateTrailingSnapshotEOF(report *CaptureInputReport, allowPartialInput, lastSnapshotTruncated bool, offset int64, ordinal uint64) {
	if !allowPartialInput || !report.ReachedEOF || report.ReadErrors > 0 || report.LinkErrors > 0 {
		return
	}
	if report.SnapshotTruncated != 1 || !lastSnapshotTruncated || report.ProcessedPackets < 2 {
		return
	}
	report.toleratedTrailingSnapshotEOF = true
	report.issue(offset, "truncated-eof", "final packet at EOF is snapshot-truncated (incl_len < orig_len)", true, ordinal)
}

func walkCaptureInput(ctx context.Context, r captureReader, report *CaptureInputReport, allowPartialInput bool, visit func([]byte, gopacket.CaptureInfo) bool) {
	lastSnapshotTruncated := false
	lastOffset := int64(0)
	lastOrdinal := uint64(0)
	defer func() {
		tolerateTrailingSnapshotEOF(report, allowPartialInput, lastSnapshotTruncated, lastOffset, lastOrdinal)
	}()
	for ctx.Err() == nil {
		var data []byte
		var ci gopacket.CaptureInfo
		var err error
		if visit == nil {
			data, ci, err = r.ZeroCopyReadPacketData()
		} else {
			data, ci, err = r.ReadPacketData()
		}
		if err == io.EOF {
			report.ReachedEOF = true
			return
		}
		if err != nil {
			var readErr *captureReadError
			errors.As(err, &readErr)
			offset, recoverable := int64(0), false
			if readErr != nil {
				offset, recoverable = readErr.Offset, readErr.Recoverable
				report.SourcePacketRecords = max(report.SourcePacketRecords, readErr.Ordinal)
			}
			ordinal := uint64(0)
			if readErr != nil {
				ordinal = readErr.Ordinal
			}
			if allowPartialInput && report.ProcessedPackets > 0 && truncatedTrailingEOF(err) {
				// The file ended inside the last record. Keep the valid prefix
				// and treat the trailing fragment as a warning, not unread input.
				report.issue(offset, "truncated-eof", err.Error(), true, ordinal)
				report.ReachedEOF = true
				return
			}
			report.ReadErrors++
			report.issue(offset, "read", err.Error(), recoverable, ordinal)
			if !recoverable {
				return
			}
			report.SkippedRecords++
			continue
		}
		report.SourcePacketRecords = max(report.SourcePacketRecords, inputPacketInfo(ci).Source.Ordinal)
		if visit != nil && !visit(data, ci) {
			return
		}
		report.ProcessedPackets++
		info := inputPacketInfo(ci)
		if info.TimestampNormalized {
			report.NormalizedTimestamps++
		}
		if info.SnaplenOverride {
			report.SnaplenOverrides++
		}
		// Snapshot truncation is a capture-header fact (incl_len < orig_len).
		// A decoder that calls SetTruncated on a short application payload of a
		// complete frame is a protocol qualification, not unread input.
		if ci.CaptureLength < ci.Length {
			report.SnapshotTruncated++
			lastSnapshotTruncated = true
		} else {
			lastSnapshotTruncated = false
		}
		lastOffset, lastOrdinal = info.Offset, info.Source.Ordinal
		if info.OrigLenRaised {
			if report.OrigLenRaised == 0 {
				report.issue(info.Offset, "origlen-raised", "record caplen exceeds origlen; origlen raised to caplen as Wireshark does", true, info.Source.Ordinal)
			}
			report.OrigLenRaised++
		}
		if info.NoTimestamp {
			report.MissingTimestamps++
			report.issue(info.Offset, "timestamp-unavailable", "PCAPNG simple packet has no timestamp; record timestamp zero is a placeholder", true, info.Source.Ordinal)
		}
	}
}

func countCaptureInput(ctx context.Context, path string, ng bool, keys ...*tlsdecrypt.Secrets) (int64, error) {
	return countCaptureInputWithSections(ctx, path, ng, false, false, keys...)
}

func countCaptureInputWithSections(ctx context.Context, path string, ng, merge, allowPartialInput bool, keys ...*tlsdecrypt.Secrets) (int64, error) {
	r, f, err := openCaptureInput(path, ng, merge)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if reader, ok := r.(*scopedNgReader); ok && len(keys) > 0 {
		reader.keyLog = keys[0].Add
	}
	report := CaptureInputReport{}
	walkCaptureInput(ctx, r, &report, allowPartialInput, nil)
	return report.ProcessedPackets, errors.Join(report.result(), ctx.Err())
}

func (c *Collector) collectCaptureInput(path string, ng bool, bpf string) (resultErr error) {
	defer c.recoverFromPanic()
	ctx, finish, err := c.beginCapture()
	if err != nil {
		return err
	}
	c.captureKind, c.captureSource = "file", path
	var written *CaptureInputReport
	defer func() {
		if c.captureCoverageError == nil {
			c.captureRunError = resultErr
		}
		finish()
		c.cleanup(false)
		resultErr = errors.Join(resultErr, c.reassemblyCoverageError, c.flowExportError, c.captureEvidenceError, c.artifactAnalysisError)
		if written != nil {
			written.Finalized = true
			resultErr = errors.Join(resultErr, c.writeCaptureInputReport(written))
		}
	}()
	readPath := path
	if c.config != nil && c.config.StageInput {
		staged, cleanup, stageErr := stageCaptureInput(path, c.config.InputScratchDir)
		if stageErr != nil {
			return stageErr
		}
		defer cleanup()
		readPath = staged
		if staged != path {
			c.printlnStdOut("staged capture input to", staged)
		}
	}
	stat, err := os.Stat(readPath)
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() {
		return fmt.Errorf("capture input must be a regular file")
	}
	c.inputSize = stat.Size()
	c.config.DecoderConfig.TLSSecrets = tlsdecrypt.NewSecrets()
	allowPartialInput := c.config != nil && c.config.AllowPartialInput
	if ctx.Err() != nil {
		return ctx.Err()
	}
	r, f, err := openCaptureInput(readPath, ng, c.config.MergePCAPNGSections)
	if err != nil {
		return err
	}
	defer f.Close()
	defer interruptCapture(ctx, ctx, func() { _ = f.Close() })()
	c.inputFileBytes = captureFileBytes(r)
	c.captureLinkType = r.LinkType()
	var filter *captureBPF
	if bpf != "" {
		if filter, err = newCaptureBPF(bpf, r.LinkType()); err != nil {
			return err
		}
	}
	c.config.BaseLayer = linkTypeToLayerType(r.LinkType())
	if c.config.BaseLayer == 0 {
		c.config.BaseLayer = gopacket.LayerTypePayload // Per-packet dispatch reports unsupported links.
	}
	packet.SetBaseLayerType(c.config.BaseLayer)
	if err := c.initialize(true); err != nil {
		return err
	}
	if reader, ok := r.(*scopedNgReader); ok {
		reader.keyLog = c.config.DecoderConfig.TLSSecrets.Add
	}
	report := CaptureInputReport{Format: "pcap", BPFFilter: bpf}
	if ng {
		report.Format = "pcapng"
	}
	stopProgress := c.printProgressInterval()
	defer close(stopProgress)
	walkCaptureInput(ctx, r, &report, allowPartialInput, func(data []byte, ci gopacket.CaptureInfo) bool {
		c.captureLinkType = ci.AncillaryData[0].(layers.LinkType)
		if filter != nil {
			match, err := filter.matches(c.captureLinkType, ci, data)
			if err != nil {
				report.Unsupported++
				info := inputPacketInfo(ci)
				report.issue(info.Offset, "unsupported", err.Error(), true, info.Source.Ordinal)
				return true
			}
			if !match {
				report.BPFExcluded++
				return true
			}
		}
		p := c.decodeRawPacketData(data, &ci)
		if failure := p.ErrorLayer(); failure != nil {
			kind := "decode"
			var linkErr *captureLinkError
			if errors.As(failure.Error(), &linkErr) {
				if linkErr.Unsupported {
					report.Unsupported++
					kind = "unsupported"
				} else {
					report.LinkErrors++
					kind = "link"
				}
			} else if p.Layers()[0] == failure || c.captureLinkType == layers.LinkTypeEthernet && p.LinkLayer() == nil {
				report.LinkErrors++
				kind = "link"
			} else {
				// A fully read malformed protocol packet is captured evidence,
				// not a corrupt PCAP record. Retain its parser qualification.
				report.DecodeErrors++
			}
			info := inputPacketInfo(ci)
			report.issue(info.Offset, kind, failure.Error().Error(), true, info.Source.Ordinal)
		}
		return c.handlePacket(p)
	})
	report.CountedPackets = report.ProcessedPackets
	atomic.StoreInt64(&c.numPackets, report.ProcessedPackets)
	if allowPartialInput {
		for _, issue := range report.Issues {
			if issue.Kind == "truncated-eof" {
				c.printlnStdOut("warning: truncated final capture record ignored at offset", issue.Offset, issue.Reason)
				break
			}
		}
	}
	inputErr := report.result()
	if inputErr != nil && report.ProcessedPackets > 0 && (report.Status == "partial" || report.Status == "unsupported") {
		c.captureCoverageError = inputErr
	}
	resultErr = errors.Join(inputErr, ctx.Err())
	if c.captureEvidence != nil {
		c.captureEvidence.SourceRecords(report.SourcePacketRecords)
	}
	c.captureInputStatus = report.Status
	c.captureComplete = report.ReachedEOF && report.Status == "complete" && resultErr == nil
	err = c.writeCaptureInputReport(&report)
	if err == nil {
		written = &report
	}
	if c.captureCoverageError != nil {
		c.captureRunError = errors.Join(ctx.Err(), err)
	}
	c.printlnStdOut("capture input status:", report.Status, "processed:", report.ProcessedPackets, "skipped:", report.SkippedRecords)
	return errors.Join(resultErr, err)
}

func captureFileBytes(r captureReader) *atomic.Int64 {
	switch reader := r.(type) {
	case *boundedPCAPReader:
		return reader.fileBytes
	case *scopedNgReader:
		return reader.fileBytes
	}
	return nil
}

// CaptureInputFile is the per-run input coverage report in the output directory.
const CaptureInputFile = "capture-input.json"

// writeCaptureInputReport replaces the report. The finalized rewrite comes
// after the output barrier, so it is synced itself.
func (c *Collector) writeCaptureInputReport(report *CaptureInputReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(c.outputDir(), CaptureInputFile), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if err == nil && report.Finalized {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
