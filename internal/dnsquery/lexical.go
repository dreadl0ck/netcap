// Package dnsquery computes causal DNS query-name lexical signals.
package dnsquery

import (
	"strings"
	"unicode"

	"github.com/dreadl0ck/netcap/internal/dnsaudit"
)

// Lexical holds per-name structural measurements. UpperRatio uses the original
// wire labels so decoder lowercasing cannot hide encoded names.
type Lexical struct {
	Name             string
	QNameEntropy     float64
	SubdomainEntropy float64
	MaxLabelLen      uint32
	MeanLabelLen     float64
	LabelCount       uint32
	DigitRatio       float64
	HexRatio         float64
	UpperRatio       float64
	ConsonantRatio   float64
	BaseDomain       string
	Subdomain        string
}

func labelsOf(name string) []string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	return strings.Split(name, ".")
}

func baseDomain(labels []string) string {
	if len(labels) >= 2 {
		return strings.ToLower(labels[len(labels)-2] + "." + labels[len(labels)-1])
	}
	if len(labels) == 1 {
		return strings.ToLower(labels[0])
	}
	return ""
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isConsonant(c byte) bool {
	switch unicode.ToLower(rune(c)) {
	case 'b', 'c', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'm', 'n', 'p', 'q', 'r', 's', 't', 'v', 'w', 'x', 'y', 'z':
		return true
	}
	return false
}

// AnalyzeName returns lexical features for one query name.
func AnalyzeName(name string) Lexical {
	labels := labelsOf(name)
	out := Lexical{Name: strings.TrimSuffix(name, "."), LabelCount: uint32(len(labels)), BaseDomain: baseDomain(labels)}
	if len(labels) == 0 {
		return out
	}
	if len(labels) > 2 {
		out.Subdomain = strings.ToLower(strings.Join(labels[:len(labels)-2], "."))
	}
	var labelLenSum, digits, hexes, uppers, consonants, letters, chars int
	for _, label := range labels {
		n := len(label)
		labelLenSum += n
		if uint32(n) > out.MaxLabelLen {
			out.MaxLabelLen = uint32(n)
		}
		for i := 0; i < n; i++ {
			c := label[i]
			chars++
			if c >= '0' && c <= '9' {
				digits++
			}
			if isHex(c) {
				hexes++
			}
			if c >= 'A' && c <= 'Z' {
				uppers++
			}
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
				letters++
				if isConsonant(c) {
					consonants++
				}
			}
		}
	}
	joined := strings.Join(labels, ".")
	out.QNameEntropy = dnsaudit.QueryNameEntropy(strings.ToLower(joined))
	if out.Subdomain != "" {
		out.SubdomainEntropy = dnsaudit.QueryNameEntropy(out.Subdomain)
	}
	out.MeanLabelLen = ratio(labelLenSum, len(labels))
	out.DigitRatio = ratio(digits, chars)
	out.HexRatio = ratio(hexes, chars)
	out.UpperRatio = ratio(uppers, chars)
	out.ConsonantRatio = ratio(consonants, letters)
	return out
}

// Asymmetry is (response-query)/(response+query) in [-1, 1], or 0 when empty.
func Asymmetry(queryBytes, responseBytes int64) float64 {
	total := queryBytes + responseBytes
	if total <= 0 {
		return 0
	}
	return float64(responseBytes-queryBytes) / float64(total)
}
