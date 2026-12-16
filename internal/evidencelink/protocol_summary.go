package evidencelink

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/dreadl0ck/netcap/defaults"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

// DNSSummary counts the DNS messages owned by one observation.
type DNSSummary struct {
	Queries    int64 `json:"queries"`
	Responses  int64 `json:"responses"`
	NXDomain   int64 `json:"nxdomain"`
	RTTSamples int64 `json:"rttSamples"`
	MeanRTTNS  int64 `json:"meanRttNs"`
	MaxRTTNS   int64 `json:"maxRttNs"`
	rttSum     int64
}

// HTTPSummary counts transactions; sizes are declared content lengths.
type HTTPSummary struct {
	Transactions  int64            `json:"transactions"`
	Methods       map[string]int64 `json:"methods"`
	StatusClasses map[string]int64 `json:"statusClasses"` // 1xx..5xx, or none without a response
	RequestBytes  int64            `json:"requestBytes"`
	ResponseBytes int64            `json:"responseBytes"`
}

// TLSSummary records handshake progress and offered or selected versions.
type TLSSummary struct {
	ClientHellos   int64            `json:"clientHellos"`
	ServerHellos   int64            `json:"serverHellos"`
	ClientVersions map[string]int64 `json:"clientVersions"` // legacy_version, hex
	ServerVersions map[string]int64 `json:"serverVersions"` // supported_versions when present, hex
	Progress       string           `json:"progress"`       // client-hello, server-hello or server-only
}

// SSHSummary counts banners and weak negotiated algorithm classes.
type SSHSummary struct {
	ClientBanners int64 `json:"clientBanners"`
	ServerBanners int64 `json:"serverBanners"`
	WeakKex       int64 `json:"weakKex"`
	WeakCipher    int64 `json:"weakCipher"`
	WeakMAC       int64 `json:"weakMac"`
}

// SMBSummary counts SMB messages; failures are responses with a nonzero status.
type SMBSummary struct {
	Requests         int64            `json:"requests"`
	Responses        int64            `json:"responses"`
	Commands         map[string]int64 `json:"commands"`
	FailedResponses  int64            `json:"failedResponses"`
	LogonFailures    int64            `json:"logonFailures"` // STATUS_LOGON_FAILURE
	Encrypted        int64            `json:"encrypted"`
	Signed           int64            `json:"signed"`
	BytesTransferred int64            `json:"bytesTransferred"`
}

// ModbusSummary counts Modbus PDUs by role and function code.
type ModbusSummary struct {
	Roles         map[string]int64 `json:"roles"` // request, response or unknown
	FunctionCodes map[string]int64 `json:"functionCodes"`
	Exceptions    int64            `json:"exceptions"`
	Writes        int64            `json:"writes"` // function codes 5, 6, 15, 16, 22 and 23
}

// MQTTSNSummary counts MQTT-SN messages by type.
type MQTTSNSummary struct {
	Messages int64            `json:"messages"`
	Types    map[string]int64 `json:"types"`
}

// ProtocolSummary aggregates the protocol records owned by one observation.
// Available lists the protocols that contributed at least one owned record.
type ProtocolSummary struct {
	ObservationID string         `json:"observationId"`
	Available     []string       `json:"available"`
	DNS           *DNSSummary    `json:"dns,omitempty"`
	HTTP          *HTTPSummary   `json:"http,omitempty"`
	TLS           *TLSSummary    `json:"tls,omitempty"`
	SSH           *SSHSummary    `json:"ssh,omitempty"`
	SMB           *SMBSummary    `json:"smb,omitempty"`
	Modbus        *ModbusSummary `json:"modbus,omitempty"`
	MQTTSN        *MQTTSNSummary `json:"mqttsn,omitempty"`
}

// SummaryReport holds every observation with owned records. Records inside
// several or no observations are counted per type in Unattributed.
type SummaryReport struct {
	Observations []*ProtocolSummary `json:"observations"`
	Unattributed map[string]int64   `json:"unattributed"`
	Truncated    bool               `json:"truncated"`
}

var summaryTypes = []string{"DNS", "HTTP", "MQTTSN", "Modbus", "SMB", "SSH", "TLSClientHello", "TLSServerHello"}

// owner returns the single observation containing a record, as Coverage counts it.
func (idx *Index) owner(cid string, at int64) *Session {
	var found *Session
	for _, s := range idx.sessions[cid] {
		if at >= s.First && at <= s.Last {
			if found != nil {
				return nil
			}
			found = s
		}
	}
	return found
}

// Summaries aggregates DNS, HTTP, TLS and SSH records by owning observation.
func (idx *Index) Summaries(dir string) (*SummaryReport, error) {
	report := &SummaryReport{Observations: []*ProtocolSummary{}, Unattributed: map[string]int64{}, Truncated: idx.full}
	byObs := map[*Session]*ProtocolSummary{}
	get := func(s *Session) *ProtocolSummary {
		if byObs[s] == nil {
			id := s.ObservationID
			if id == "" {
				id = "ordinal:" + strconv.FormatInt(s.Ordinal, 10)
			}
			byObs[s] = &ProtocolSummary{ObservationID: id}
		}
		return byObs[s]
	}
	files := map[string]string{}
	for _, f := range auditFiles(dir) {
		files[f.typ] = f.path
	}
	for _, typ := range summaryTypes {
		path, ok := files[typ]
		if !ok {
			continue
		}
		err := eachRecord(path, typ, func(message any) {
			var cid string
			var at int64
			switch m := message.(type) {
			case *types.DNS:
				cid, at = m.CommunityID, m.Timestamp
			case *types.HTTP:
				cid, at = m.CommunityID, m.Timestamp
			case *types.SSH:
				cid, at = m.CommunityID, m.Timestamp
			case *types.TLSClientHello:
				cid, at = m.CommunityID, m.Timestamp
			case *types.TLSServerHello:
				cid, at = m.CommunityID, m.Timestamp
			case *types.SMB:
				cid, at = m.CommunityID, m.Timestamp
			case *types.Modbus:
				cid, at = m.CommunityID, m.Timestamp
			case *types.MQTTSN:
				cid, at = m.CommunityID, m.Timestamp
			}
			var s *Session
			if record, ok := message.(interface {
				GetEvidence() *types.ProtocolEvidence
			}); ok && record.GetEvidence() != nil {
				s = idx.byObs[record.GetEvidence().ParentObservationID]
				if s != nil && (s.CommunityID != cid || s.networkScope != record.GetEvidence().NetworkScope) {
					s = nil
				}
			} else if Joinable(cid) {
				s = idx.owner(cid, at)
			}
			if s == nil {
				report.Unattributed[typ]++
				return
			}
			addSummary(get(s), message)
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
	}
	for _, summary := range byObs {
		finishSummary(summary)
		report.Observations = append(report.Observations, summary)
	}
	sort.Slice(report.Observations, func(i, j int) bool {
		return report.Observations[i].ObservationID < report.Observations[j].ObservationID
	})
	return report, nil
}

func eachRecord(path, typ string, fn func(any)) error {
	reader, err := netio.Open(path, defaults.BufferSize)
	if err != nil {
		return err
	}
	defer reader.Close()
	header, err := reader.ReadHeader()
	if errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	if header.Type.String() != "NC_"+typ {
		return errors.New("audit filename does not match header record type")
	}
	for {
		message := netio.InitRecord(header.Type)
		if err := reader.Next(message); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		fn(message)
	}
}

func addSummary(p *ProtocolSummary, message any) {
	switch m := message.(type) {
	case *types.DNS:
		if p.DNS == nil {
			p.DNS = &DNSSummary{}
		}
		if !m.QR {
			p.DNS.Queries++
			return
		}
		p.DNS.Responses++
		if m.IsNXDOMAIN {
			p.DNS.NXDomain++
		}
		if m.RTT > 0 {
			p.DNS.RTTSamples++
			p.DNS.rttSum += m.RTT
			p.DNS.MaxRTTNS = max(p.DNS.MaxRTTNS, m.RTT)
		}
	case *types.HTTP:
		if p.HTTP == nil {
			p.HTTP = &HTTPSummary{Methods: map[string]int64{}, StatusClasses: map[string]int64{}}
		}
		p.HTTP.Transactions++
		if m.Method != "" {
			p.HTTP.Methods[m.Method]++
		}
		class := "none"
		if m.StatusCode >= 100 && m.StatusCode < 600 {
			class = strconv.Itoa(int(m.StatusCode/100)) + "xx"
		}
		p.HTTP.StatusClasses[class]++
		p.HTTP.RequestBytes += int64(max(m.ReqContentLength, 0))
		p.HTTP.ResponseBytes += int64(max(m.ResContentLength, 0))
	case *types.TLSClientHello:
		tls(p).ClientHellos++
		tls(p).ClientVersions[fmt.Sprintf("0x%04x", m.HandshakeVersion)]++
	case *types.TLSServerHello:
		tls(p).ServerHellos++
		version := m.SupportedVersion
		if version == 0 {
			version = m.Version
		}
		tls(p).ServerVersions[fmt.Sprintf("0x%04x", version)]++
	case *types.SMB:
		if p.SMB == nil {
			p.SMB = &SMBSummary{Commands: map[string]int64{}}
		}
		if m.IsResponse {
			p.SMB.Responses++
			if m.Status != 0 {
				p.SMB.FailedResponses++
			}
			if m.Status == 0xC000006D {
				p.SMB.LogonFailures++
			}
		} else {
			p.SMB.Requests++
		}
		if m.CommandName != "" {
			p.SMB.Commands[m.CommandName]++
		}
		if m.IsEncrypted {
			p.SMB.Encrypted++
		}
		if m.IsSigned {
			p.SMB.Signed++
		}
		p.SMB.BytesTransferred += max(m.BytesTransferred, 0)
	case *types.Modbus:
		if p.Modbus == nil {
			p.Modbus = &ModbusSummary{Roles: map[string]int64{}, FunctionCodes: map[string]int64{}}
		}
		role := m.MessageRole
		if role == "" {
			role = "unknown"
		}
		p.Modbus.Roles[role]++
		p.Modbus.FunctionCodes[strconv.Itoa(int(m.FunctionCode))]++
		if m.Exception {
			p.Modbus.Exceptions++
		}
		switch m.FunctionCode {
		case 5, 6, 15, 16, 22, 23:
			if role == "request" {
				p.Modbus.Writes++
			}
		}
	case *types.MQTTSN:
		if p.MQTTSN == nil {
			p.MQTTSN = &MQTTSNSummary{Types: map[string]int64{}}
		}
		p.MQTTSN.Messages++
		name := m.MessageTypeName
		if name == "" {
			name = strconv.Itoa(int(m.MessageType))
		}
		p.MQTTSN.Types[name]++
	case *types.SSH:
		if p.SSH == nil {
			p.SSH = &SSHSummary{}
		}
		if m.IsClient {
			p.SSH.ClientBanners++
		} else {
			p.SSH.ServerBanners++
		}
		for _, weak := range []struct {
			set     bool
			counter *int64
		}{{m.HasWeakKex, &p.SSH.WeakKex}, {m.HasWeakCipher, &p.SSH.WeakCipher}, {m.HasWeakMAC, &p.SSH.WeakMAC}} {
			if weak.set {
				*weak.counter++
			}
		}
	}
}

func tls(p *ProtocolSummary) *TLSSummary {
	if p.TLS == nil {
		p.TLS = &TLSSummary{ClientVersions: map[string]int64{}, ServerVersions: map[string]int64{}}
	}
	return p.TLS
}

func finishSummary(p *ProtocolSummary) {
	if p.DNS != nil {
		p.Available = append(p.Available, "dns")
		if p.DNS.RTTSamples > 0 {
			p.DNS.MeanRTTNS = p.DNS.rttSum / p.DNS.RTTSamples
		}
	}
	if p.HTTP != nil {
		p.Available = append(p.Available, "http")
	}
	if p.SSH != nil {
		p.Available = append(p.Available, "ssh")
	}
	if p.SMB != nil {
		p.Available = append(p.Available, "smb")
	}
	if p.Modbus != nil {
		p.Available = append(p.Available, "modbus")
	}
	if p.MQTTSN != nil {
		p.Available = append(p.Available, "mqttsn")
	}
	if t := p.TLS; t != nil {
		p.Available = append(p.Available, "tls")
		switch {
		case t.ClientHellos > 0 && t.ServerHellos > 0:
			t.Progress = "server-hello"
		case t.ClientHellos > 0:
			t.Progress = "client-hello"
		default:
			t.Progress = "server-only"
		}
	}
}
