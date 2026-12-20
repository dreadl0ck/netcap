package packet

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/types"
)

var (
	numericalPseudonyms = map[string]bool{"SrcIP": true, "DstIP": true, "CommunityID": true, "ObservationID": true, "NetworkScope": true, "SrcDeviceID": true, "DstDeviceID": true}
	numericalExcluded   = map[string]bool{
		"SrcMAC": true, "DstMAC": true, "Sni": true, "SrcGeoLocation": true, "DstGeoLocation": true, "SrcASN": true, "DstASN": true,
		"DNSResolvedName": true, "DNSResolvedAt": true, "DNSResolutionState": true, "Encapsulations": true,
		"TorLikeCertificateSHA256": true, "Ja4": true, "TorEvidence": true, "Ja4LClient": true, "Ja4LServer": true, "SynTtl": true,
		"SynTimestamp": true, "SynAckTimestamp": true, "TcpRttNanos": true, "ClientHelloTimestamp": true, "ServerHelloTimestamp": true, "TlsHandshakeNanos": true,
	}
)

// Every Connection field must be classified, so a new field cannot reach a
// numerical export without review.
func TestNumericalProfileClassifiesEveryField(t *testing.T) {
	in := &types.Connection{}
	v := reflect.ValueOf(in).Elem()
	fields := 0
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if f.Tag.Get("protobuf") == "" {
			continue
		}
		fields++
		switch x := v.Field(i); x.Kind() {
		case reflect.String:
			x.SetString("secret-" + f.Name)
		case reflect.Int32, reflect.Int64:
			x.SetInt(7)
		case reflect.Uint64:
			x.SetUint(7)
		case reflect.Float64:
			x.SetFloat(7)
		case reflect.Bool:
			x.SetBool(true)
		case reflect.Slice:
			x.Set(reflect.MakeSlice(x.Type(), 1, 1))
			if e := x.Index(0); e.Kind() == reflect.String {
				e.SetString("secret-" + f.Name)
			} else if e.Kind() == reflect.Ptr {
				e.Set(reflect.New(e.Type().Elem()))
			}
		case reflect.Ptr:
			x.Set(reflect.New(x.Type().Elem()))
		default:
			t.Fatalf("unhandled kind for %s", f.Name)
		}
	}
	out := reflect.ValueOf(numericalConnection(in, []byte("key"))).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if f.Tag.Get("protobuf") == "" {
			continue
		}
		got, want := out.Field(i), v.Field(i)
		switch {
		case numericalPseudonyms[f.Name]:
			if s := got.String(); !strings.HasPrefix(s, "anon:") || strings.Contains(s, "secret") {
				t.Errorf("%s not pseudonymized: %q", f.Name, s)
			}
		case numericalExcluded[f.Name]:
			if !got.IsZero() {
				t.Errorf("%s leaked", f.Name)
			}
		default:
			if !reflect.DeepEqual(got.Interface(), want.Interface()) {
				t.Errorf("%s is neither allowlisted nor classified as excluded", f.Name)
			}
		}
	}
	if fields < 80 {
		t.Fatalf("only %d protobuf fields found", fields)
	}
	a, b := pseudonym([]byte("run-1"), "ip", "192.0.2.1"), pseudonym([]byte("run-2"), "ip", "192.0.2.1")
	if a == b || a != pseudonym([]byte("run-1"), "ip", "192.0.2.1") || a == pseudonym([]byte("run-1"), "community", "192.0.2.1") {
		t.Fatal("pseudonyms must be stable within a run and scoped by key and kind")
	}
}
