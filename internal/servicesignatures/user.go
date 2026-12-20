package servicesignatures

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// User signatures are operator-authored RE2 patterns over the server's first
// bytes. They live beside the verified catalogue and are checked before it.
const (
	UserFormat        = "netcap-user-service-signatures"
	UserFileName      = "service-signatures-user.json"
	MaxUserSignatures = 256
	MaxPatternBytes   = 1024
	maxUserPorts      = 32
	maxCaptureBytes   = 128
)

type UserSignature struct {
	ID        string `json:"id"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Ports     []int  `json:"ports,omitempty"`
	// Pattern is matched against the first MaxBannerBytes the server sent.
	Pattern string `json:"pattern"`
	// Product and Version may reference capture groups as $1 or ${name}.
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
}

type UserCatalogue struct {
	Format        string          `json:"format"`
	SchemaVersion int             `json:"schema_version"`
	Signatures    []UserSignature `json:"signatures"`
}

type userRule struct {
	UserSignature
	re    *regexp.Regexp
	ports map[int]bool
}

var (
	userIDPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	userProtocolPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func compileUser(s UserSignature) (userRule, error) {
	switch {
	case !userIDPattern.MatchString(s.ID) || strings.HasPrefix(s.ID, "netcap."):
		return userRule{}, fmt.Errorf("signature id %q must be 1-128 lowercase letters, digits, '.', '_' or '-' and must not start with netcap.", s.ID)
	case !userProtocolPattern.MatchString(s.Protocol):
		return userRule{}, fmt.Errorf("%s: protocol must be 1-32 lowercase letters, digits or '-'", s.ID)
	case s.Transport != "tcp" && s.Transport != "udp":
		return userRule{}, fmt.Errorf("%s: transport must be tcp or udp", s.ID)
	case s.Pattern == "" || len(s.Pattern) > MaxPatternBytes:
		return userRule{}, fmt.Errorf("%s: pattern must be 1-%d bytes", s.ID, MaxPatternBytes)
	case len(s.Ports) > maxUserPorts:
		return userRule{}, fmt.Errorf("%s: at most %d ports", s.ID, maxUserPorts)
	case len(s.Product) > maxCaptureBytes || len(s.Version) > maxCaptureBytes:
		return userRule{}, fmt.Errorf("%s: product and version templates are limited to %d bytes", s.ID, maxCaptureBytes)
	}
	re, err := regexp.Compile(s.Pattern)
	if err != nil {
		return userRule{}, fmt.Errorf("%s: invalid pattern: %w", s.ID, err)
	}
	if re.MatchString("") {
		return userRule{}, fmt.Errorf("%s: pattern matches an empty greeting", s.ID)
	}
	ports := make(map[int]bool, len(s.Ports))
	for _, p := range s.Ports {
		if p < 1 || p > 65535 || ports[p] {
			return userRule{}, fmt.Errorf("%s: invalid or repeated port %d", s.ID, p)
		}
		ports[p] = true
	}
	return userRule{UserSignature: s, re: re, ports: ports}, nil
}

func compileUserSet(sigs []UserSignature) ([]userRule, error) {
	if len(sigs) > MaxUserSignatures {
		return nil, fmt.Errorf("at most %d user signatures", MaxUserSignatures)
	}
	rules, ids := make([]userRule, 0, len(sigs)), map[string]bool{}
	for _, s := range sigs {
		r, err := compileUser(s)
		if err != nil {
			return nil, err
		}
		if ids[s.ID] {
			return nil, fmt.Errorf("duplicate signature id %q", s.ID)
		}
		ids[s.ID] = true
		rules = append(rules, r)
	}
	return rules, nil
}

// ValidateUser reports the first invalid signature in sigs.
func ValidateUser(sigs []UserSignature) error {
	_, err := compileUserSet(sigs)
	return err
}

// LoadUser reads the user catalogue; a missing file is an empty catalogue.
func LoadUser(path string) ([]UserSignature, error) {
	f, err := openCatalogue(path)
	if errors.Is(err, os.ErrNotExist) {
		return []UserSignature{}, nil
	}
	if err != nil {
		return []UserSignature{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxCatalogueBytes+1))
	if err != nil {
		return []UserSignature{}, err
	}
	if len(b) > MaxCatalogueBytes {
		return []UserSignature{}, errors.New("user signatures exceed 1 MiB")
	}
	var c UserCatalogue
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return []UserSignature{}, err
	}
	if c.Format != UserFormat || c.SchemaVersion != SchemaVersion {
		return []UserSignature{}, errors.New("unsupported user signature file")
	}
	if c.Signatures == nil {
		c.Signatures = []UserSignature{}
	}
	if err := ValidateUser(c.Signatures); err != nil {
		return []UserSignature{}, err
	}
	return c.Signatures, nil
}

// SaveUser validates and atomically replaces the user catalogue.
func SaveUser(path string, sigs []UserSignature) error {
	if sigs == nil {
		sigs = []UserSignature{}
	}
	if err := ValidateUser(sigs); err != nil {
		return err
	}
	b, err := json.MarshalIndent(UserCatalogue{Format: UserFormat, SchemaVersion: SchemaVersion, Signatures: sigs}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".service-signatures-user-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// WithUser returns a copy of e that checks sigs before its catalogue rules.
func (e *Engine) WithUser(sigs []UserSignature) (*Engine, error) {
	rules, err := compileUserSet(sigs)
	if err != nil {
		return e, err
	}
	c := *e
	c.user = rules
	return &c, nil
}

// User returns the engine's user signatures.
func (e *Engine) User() []UserSignature {
	out := make([]UserSignature, 0, len(e.user))
	for _, r := range e.user {
		s := r.UserSignature
		s.Ports = append([]int(nil), s.Ports...)
		out = append(out, s)
	}
	return out
}

// TestUser matches one signature against a sample greeting, ignoring its ports.
func TestUser(s UserSignature, banner []byte) (Result, bool, error) {
	r, err := compileUser(s)
	if err != nil {
		return Result{}, false, err
	}
	r.ports = nil
	res, ok := r.identify(banner, s.Transport, 0)
	return res, ok, nil
}

func (r userRule) identify(data []byte, transport string, port int) (Result, bool) {
	if transport != r.Transport || len(r.ports) > 0 && !r.ports[port] {
		return Result{}, false
	}
	m := r.re.FindSubmatchIndex(data)
	if m == nil {
		return Result{}, false
	}
	expand := func(template string) string {
		if template == "" {
			return ""
		}
		return printable(string(r.re.Expand(nil, []byte(template), data, m)))
	}
	return Result{ID: r.ID, Protocol: r.Protocol, Product: expand(r.Product), Version: expand(r.Version)}, true
}

// printable keeps captured banner text safe to store and display.
func printable(s string) string {
	b := make([]byte, 0, min(len(s), maxCaptureBytes))
	for i := 0; i < len(s) && len(b) < maxCaptureBytes; i++ {
		if s[i] >= 32 && s[i] <= 126 {
			b = append(b, s[i])
		}
	}
	return strings.TrimSpace(string(b))
}
