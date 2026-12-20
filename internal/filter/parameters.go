package filter

import (
	"encoding/base64"
	"net/mail"
	"slices"
	"strings"
)

// EncodedEmail recognizes a bare base64-encoded address without exposing it.
func EncodedEmail(value string) bool {
	if len(value) < 8 || len(value) > 344 || strings.ContainsAny(value, "\r\n\t ") {
		return false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err := encoding.Strict().DecodeString(value)
		if err != nil {
			continue
		}
		email := string(decoded)
		addr, err := mail.ParseAddress(email)
		_, domain, _ := strings.Cut(email, "@")
		return err == nil && addr.Address == email && strings.Contains(domain, ".")
	}
	return false
}

// ParamEncodedEmail bounds work over untrusted parameter maps.
func ParamEncodedEmail(parameters map[string]string) bool {
	if len(parameters) > 256 {
		return false
	}
	for _, value := range parameters {
		if EncodedEmail(value) {
			return true
		}
	}
	return false
}

// ParamMatches looks only at parsed parameter values. Limits are deterministic
// and shared by the live and audit replay evaluators.
func ParamMatches(parameters map[string]string, pattern string) bool {
	if len(parameters) == 0 || len(parameters) > 256 {
		return false
	}
	keys := make([]string, 0, len(parameters))
	for key := range parameters {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	remaining := 64 << 10
	for _, key := range keys {
		value := parameters[key]
		n := min(len(value), 8<<10, remaining)
		if MatchesPattern(value[:n], pattern) {
			return true
		}
		remaining -= n
		if remaining == 0 {
			break
		}
	}
	return false
}
