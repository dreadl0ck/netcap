// Package otfields projects decoded industrial values before packet buffers are reused.
package otfields

import (
	"bytes"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gopacket/gopacket/layers"

	"github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/types"
)

const (
	maxFields = 32768
	maxBytes  = 4 << 20
	maxDepth  = 48
)

type Builder struct {
	out     *types.OTDetails
	payload bool
	left    int
}

func New(payload bool) *Builder {
	return &Builder{out: &types.OTDetails{}, payload: payload, left: maxBytes}
}
func Capture() *Builder { return New(config.Instance != nil && config.Instance.IncludePayloads) }
func Project(path string, value any) *types.OTDetails {
	b := Capture()
	b.Add(path, value)
	return b.Details()
}
func (b *Builder) Details() *types.OTDetails { return b.out }
func (b *Builder) Add(path string, value any) {
	if value != nil {
		b.walk(path, reflect.ValueOf(value), 0)
	}
}

func (b *Builder) stop(path string) { b.out.Truncated = true; b.out.LimitPath = path }

func (b *Builder) emit(f *types.OTField) {
	b.left -= f.Size() + 8
	if b.left < 0 || len(b.out.Fields) >= maxFields {
		b.stop(f.Path)
		return
	}
	b.out.Fields = append(b.out.Fields, f)
}

func sensitive(name string) bool {
	switch name {
	case "Password", "Passphrase", "PrivateKey", "Secret", "SessionKey", "KeyMaterial", "UserIdentityToken", "AuthenticationValue", "AuthenticationToken", "UserToken", "NewPassword", "KeyData", "AuthKey", "IdentityToken", "WrappedKey", "DisclosedKey":
		return true
	}
	return false
}

func (b *Builder) walk(path string, v reflect.Value, depth int) {
	if b.out.Truncated {
		return
	}
	if depth > maxDepth || len(b.out.Fields) >= maxFields || len(path) > 2048 {
		b.stop(path)
		return
	}
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			if v.Kind() == reflect.Interface {
				b.emit(&types.OTField{Path: path, Type: v.Type().String(), State: "null"})
			}
			return
		}
		if v.CanInterface() {
			if _, ok := v.Interface().(error); ok {
				b.emit(&types.OTField{Path: path, Type: "error", State: "error", Text: reflect.TypeOf(v.Interface()).String()})
				return
			}
		}
		v = v.Elem()
		depth++
		if depth > maxDepth {
			b.stop(path)
			return
		}
	}
	typ := v.Type()
	f := &types.OTField{Path: path, Type: typ.String()}
	switch v.Kind() {
	case reflect.Struct:
		if typ == reflect.TypeFor[time.Time]() {
			f.Text = v.Interface().(time.Time).UTC().Format(time.RFC3339Nano)
			break
		}
		for i := 0; i < v.NumField() && !b.out.Truncated; i++ {
			sf := typ.Field(i)
			if !sf.IsExported() || sf.Type == reflect.TypeFor[layers.BaseLayer]() {
				continue
			}
			p := path + "." + sf.Name
			if sensitive(sf.Name) {
				if !v.Field(i).IsZero() {
					b.emit(&types.OTField{Path: p, Type: sf.Type.String(), State: "redacted"})
				}
				continue
			}
			b.walk(p, v.Field(i), depth+1)
		}
		if !b.out.Truncated {
			b.expand(path, v, depth)
		}
		return
	case reflect.Slice, reflect.Array:
		f.Length = uint32(v.Len())
		switch {
		case v.Kind() == reflect.Slice && v.IsNil():
			f.State = "null"
		case v.Len() == 0:
			f.State = "empty"
		case typ.Elem() == reflect.TypeFor[byte]() && v.Kind() == reflect.Slice:
			if !b.payload {
				f.State = "omitted"
			} else if v.Len() > b.left {
				b.stop(path)
				return
			} else {
				f.Octets = bytes.Clone(v.Bytes())
			}
		default:
			for i := 0; i < v.Len() && !b.out.Truncated; i++ {
				b.walk(path+"["+strconv.Itoa(i)+"]", v.Index(i), depth+1)
			}
			return
		}
	case reflect.String:
		if v.Len() > b.left {
			b.stop(path)
			return
		}
		if utf8.ValidString(v.String()) {
			f.Text = strings.Clone(v.String())
		} else {
			f.State = "invalid-utf8"
			if b.payload {
				f.Octets = []byte(v.String())
			}
		}
	case reflect.Bool:
		f.Boolean = v.Bool()
		f.Text = strconv.FormatBool(f.Boolean)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		f.Signed = v.Int()
		f.Text = strconv.FormatInt(f.Signed, 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		f.Unsigned = v.Uint()
		f.Text = strconv.FormatUint(f.Unsigned, 10)
	case reflect.Float32, reflect.Float64:
		n := v.Float()
		f.Text = strconv.FormatFloat(n, 'g', -1, typ.Bits())
		if math.IsNaN(n) || math.IsInf(n, 0) {
			f.State = "nonfinite"
		} else {
			f.Real = n
		}
	default:
		b.stop(path)
		return
	}
	b.emit(f)
}

// Some layers defer typed decoding until the consumer asks for a view.
func (b *Builder) expand(path string, v reflect.Value, depth int) {
	var x any
	var err error
	switch v.Type() {
	case reflect.TypeFor[layers.PTPTLV]():
		x, err = v.Interface().(layers.PTPTLV).Decode()
	case reflect.TypeFor[layers.PTPManagementTLV]():
		m := v.Interface().(layers.PTPManagementTLV)
		x, err = m.Decode()
	case reflect.TypeFor[layers.PTPOrganizationExtension]():
		x, err = v.Interface().(layers.PTPOrganizationExtension).Decode()
	case reflect.TypeFor[layers.SVASDU]():
		a := v.Interface().(layers.SVASDU)
		if len(a.Sample) != 64 {
			return
		}
		x, err = a.Samples92LE()
		path += ".Samples92LE"
	case reflect.TypeFor[layers.DNP3ObjectHeader]():
		h := v.Interface().(layers.DNP3ObjectHeader)
		n := len(h.Objects)
		if h.BitsPerObject > 0 {
			n = int(min(h.Count, uint64(len(h.Data)*8/int(h.BitsPerObject))))
		}
		for i := 0; i < n && !b.out.Truncated; i++ {
			value, e := h.Value(i)
			b.view(path+".Values["+strconv.Itoa(i)+"]", value, e, depth)
		}
		return
	default:
		return
	}
	b.view(path+".Decoded", x, err, depth)
}

func (b *Builder) view(path string, x any, err error, depth int) {
	if x != nil {
		b.walk(path, reflect.ValueOf(x), depth+1)
	}
	if err != nil && !b.out.Truncated {
		b.emit(&types.OTField{Path: path + ".Error", Type: "error", State: "error", Text: reflect.TypeOf(err).String()})
	}
}
