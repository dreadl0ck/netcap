// Package mlfeatures packs Connection snapshots into versioned ML feature vectors.
package mlfeatures

import (
	"math"

	"github.com/dreadl0ck/netcap/types"
)

const (
	SchemaV08 = "v0.8"
	SchemaV09 = "v0.9"
)

// V08Names are the Connection-derived protocol columns used by the v0.8 DPI
// pipeline after the host-window prefix. Missing objects emit zeros.
var V08Names = []string{
	"dns_has_prior", "dns_ttl_bucket", "dns_resolved_ttl", "dns_qname_entropy", "dns_nxdomain_300s",
	"tls_client_hello", "tls_server_hello", "tls_sni_present", "tls_alpn_present",
	"tls_cipher_suite_count", "tls_extension_count", "tls_version",
	"tls_ja4_present", "tls_ja4s_present", "tls_handshake_nanos",
	"http_req", "http_resp", "http_2xx", "http_3xx", "http_4xx", "http_5xx",
	"http_write", "http_post_or_write", "http_host_present", "http_ua_present",
	"http_host_len_max", "http_ua_len_max", "http_host_len_sum", "http_ua_len_sum",
	"modbus_req", "modbus_resp", "modbus_write", "modbus_write_ratio",
	"modbus_exc", "modbus_unique_fc", "modbus_reg_span",
}

// V09ExtraNames are appended after V08Names when schema v0.9 is selected.
var V09ExtraNames = []string{
	"l2_src_arp_300s", "l2_dst_arp_300s", "l2_src_gratuitous_arp_300s", "l2_dst_gratuitous_arp_300s",
	"l2_src_macs_per_ip", "l2_dst_macs_per_ip", "l2_src_ips_per_mac", "l2_dst_ips_per_mac",
	"l2_src_mac_churn_300s", "l2_dst_mac_churn_300s", "l2_broadcast_300s", "l2_broadcast_rate",
	"l2_arp_reply_300s", "l2_unsolicited_arp_300s", "l2_src_mac_mismatch", "l2_incomplete",
	"dnsq_present", "dnsq_entropy", "dnsq_sub_entropy", "dnsq_max_label_len", "dnsq_mean_label_len",
	"dnsq_label_count", "dnsq_digit_ratio", "dnsq_hex_ratio", "dnsq_upper_ratio", "dnsq_consonant_ratio",
	"dnsq_unique_qnames", "dnsq_unique_subdomains", "dnsq_subdomain_ratio", "dnsq_host_unique_subdomains_300s",
	"dnsq_txt", "dnsq_null", "dnsq_cname", "dnsq_any", "dnsq_nxdomain_rate", "dnsq_query_len_mean",
	"dnsq_len_asymmetry", "dnsq_query_count", "dnsq_response_count",
	"peer_src_unseen", "peer_pair_unseen", "peer_service_unseen", "peer_sni_unseen",
	"peer_beacon_count", "peer_beacon_iat_mean_ns", "peer_beacon_iat_cv", "peer_sni_iat_cv",
	"peer_src_fanout_300s", "peer_dst_fanin_300s", "peer_src_port_div_300s", "peer_src_proto_div_300s",
	"peer_src_starts_300s", "peer_dst_starts_300s", "peer_pair_starts_300s", "peer_service_starts_300s",
	"peer_src_new_peer_ratio", "peer_history_incomplete",
}

func Names(schema string) []string {
	if schema == SchemaV09 {
		out := make([]string, 0, len(V08Names)+len(V09ExtraNames))
		return append(append(out, V08Names...), V09ExtraNames...)
	}
	return append([]string(nil), V08Names...)
}

func b2f(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func nan() float64 { return math.NaN() }

// Vector packs one Connection snapshot. v0.8 emits 36 protocol columns.
// v0.9 appends L2, DNS lexical and peer-history columns. Undefined ratios are NaN.
func Vector(c *types.Connection, schema string) []float64 {
	out := make([]float64, 0, len(Names(schema)))
	out = append(out, v08Vector(c)...)
	if schema == SchemaV09 {
		out = append(out, v09Extra(c)...)
	}
	return out
}

func v08Vector(c *types.Connection) []float64 {
	out := make([]float64, 36)
	if d := c.DNSContext; d != nil {
		out[0] = b2f(d.HasPriorDNS)
		out[1] = float64(d.DNSTTLBucket)
		out[2] = float64(d.ResolvedTTL)
		out[3] = d.DNSQNameEntropy
		out[4] = float64(d.NXDomainHost300S)
	}
	if t := c.StreamingTLS; t != nil {
		out[5] = b2f(t.ClientHelloPresent)
		out[6] = b2f(t.ServerHelloPresent)
		out[7] = b2f(t.SNIPresent)
		out[8] = b2f(t.ALPNPresent)
		out[9] = float64(t.CipherSuiteCount)
		out[10] = float64(t.ExtensionCount)
		out[11] = float64(t.Version)
		out[12] = b2f(t.JA4Present)
		out[13] = b2f(t.JA4SPresent)
		out[14] = float64(t.HandshakeNanos)
	}
	if h := c.StreamingHTTP; h != nil {
		out[15] = float64(h.RequestCount)
		out[16] = float64(h.ResponseCount)
		out[17] = float64(h.Status2XX)
		out[18] = float64(h.Status3XX)
		out[19] = float64(h.Status4XX)
		out[20] = float64(h.Status5XX)
		out[21] = float64(h.WriteMethodCount)
		out[22] = b2f(h.POSTOrWrite)
		out[23] = b2f(h.HostPresent)
		out[24] = b2f(h.UserAgentPresent)
		out[25] = float64(h.HostLenMax)
		out[26] = float64(h.UserAgentLenMax)
		out[27] = float64(h.HostLenSum)
		out[28] = float64(h.UserAgentLenSum)
	}
	if c.ICS != nil && c.ICS.Modbus != nil {
		m := c.ICS.Modbus
		out[29] = float64(m.RequestCount)
		out[30] = float64(m.ResponseCount)
		out[31] = float64(m.WriteCount)
		out[32] = m.WriteRatio
		out[33] = float64(m.ExceptionCount)
		out[34] = float64(m.UniqueFunctionCodes)
		out[35] = float64(m.RegisterSpan)
	}
	return out
}

func v09Extra(c *types.Connection) []float64 {
	out := make([]float64, len(V09ExtraNames))
	out[45] = nan()
	out[46] = nan()
	if l2 := c.L2Context; l2 != nil {
		out[0] = float64(l2.SrcARP300S)
		out[1] = float64(l2.DstARP300S)
		out[2] = float64(l2.SrcGratuitousARP300S)
		out[3] = float64(l2.DstGratuitousARP300S)
		out[4] = float64(l2.SrcMACsPerIP)
		out[5] = float64(l2.DstMACsPerIP)
		out[6] = float64(l2.SrcIPsPerMAC)
		out[7] = float64(l2.DstIPsPerMAC)
		out[8] = float64(l2.SrcMACChurn300S)
		out[9] = float64(l2.DstMACChurn300S)
		out[10] = float64(l2.Broadcast300S)
		out[11] = l2.BroadcastRate
		out[12] = float64(l2.ARPReply300S)
		out[13] = float64(l2.UnsolicitedARP300S)
		out[14] = b2f(l2.SrcMACMismatch)
		out[15] = b2f(l2.Incomplete)
	}
	if q := c.DNSQuery; q != nil && q.Present {
		out[16] = 1
		out[17] = q.QNameEntropy
		out[18] = q.SubdomainEntropy
		out[19] = float64(q.MaxLabelLen)
		out[20] = q.MeanLabelLen
		out[21] = float64(q.LabelCount)
		out[22] = q.DigitRatio
		out[23] = q.HexRatio
		out[24] = q.UpperRatio
		out[25] = q.ConsonantRatio
		out[26] = float64(q.UniqueQNames)
		out[27] = float64(q.UniqueSubdomains)
		out[28] = q.SubdomainRatio
		out[29] = float64(q.HostUniqueSubdomains300S)
		out[30] = b2f(q.TXT)
		out[31] = b2f(q.NULL)
		out[32] = b2f(q.CNAME)
		out[33] = b2f(q.ANY)
		out[34] = q.NXDomainRate
		out[35] = q.QueryLenMean
		out[36] = q.LenAsymmetry
		out[37] = float64(q.QueryCount)
		out[38] = float64(q.ResponseCount)
	}
	if p := c.PeerHistory; p != nil {
		out[39] = b2f(p.SrcUnseen)
		out[40] = b2f(p.PairUnseen)
		out[41] = b2f(p.ServiceUnseen)
		out[42] = b2f(p.SNIUnseen)
		out[43] = float64(p.BeaconCount)
		out[44] = p.BeaconIATMeanNS
		out[45] = p.BeaconIATCV
		out[46] = p.SNIIATCV
		out[47] = float64(p.SrcFanout300S)
		out[48] = float64(p.DstFanin300S)
		out[49] = float64(p.SrcPortDiv300S)
		out[50] = float64(p.SrcProtoDiv300S)
		out[51] = float64(p.SrcStarts300S)
		out[52] = float64(p.DstStarts300S)
		out[53] = float64(p.PairStarts300S)
		out[54] = float64(p.ServiceStarts300S)
		out[55] = p.SrcNewPeerRatio
		out[56] = b2f(p.Incomplete)
	}
	return out
}
