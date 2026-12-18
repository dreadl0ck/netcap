package types

import (
	"strconv"
	"strings"
	"testing"

	"github.com/dreadl0ck/netcap/internal/encoder"
	"github.com/gogo/protobuf/jsonpb"
	"github.com/gogo/protobuf/proto"
)

// A measured zero and an unmeasured field must stay distinct after protobuf,
// JSON and the CSV/d-table export. Proto3 would otherwise store both as 0.
func TestMeasuredZeroRoundTrip(t *testing.T) {
	encoder.SetConfig(&encoder.Config{MinMax: true})
	t.Cleanup(func() { encoder.SetConfig(nil) })
	c := &Connection{
		Statistics: &ConnectionStatistics{
			Client: &ConnectionDirectionStatistics{
				MinGapNS:     0,
				MinWireBytes: 0,
				Measured:     SetMeasured(0, MeasuredDirectionMinGapNS),
			},
		},
		Prefix: &ConnectionPrefix{
			Length:        1,
			PayloadBytes:  []uint32{0},
			GapNS:         []int64{0},
			EntryMeasured: []uint32{uint32(SetMeasured(0, MeasuredPrefixPayloadBytes))},
		},
	}
	encoded, err := proto.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Connection
	if err := proto.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	client := decoded.GetStatistics().GetClient()
	if client == nil || !HasMeasured(client.Measured, MeasuredDirectionMinGapNS) || HasMeasured(client.Measured, MeasuredDirectionMinWireBytes) || client.MinGapNS != 0 || client.MinWireBytes != 0 {
		t.Fatalf("protobuf collapsed presence: %+v", client)
	}
	if len(decoded.GetPrefix().GetEntryMeasured()) != 1 || !HasMeasured(uint64(decoded.Prefix.EntryMeasured[0]), MeasuredPrefixPayloadBytes) || HasMeasured(uint64(decoded.Prefix.EntryMeasured[0]), MeasuredPrefixGapNS) {
		t.Fatalf("protobuf collapsed prefix presence: %+v", decoded.Prefix)
	}

	text, err := c.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON Connection
	if err := jsonpb.Unmarshal(strings.NewReader(text), &fromJSON); err != nil {
		t.Fatal(err)
	}
	jsonClient := fromJSON.GetStatistics().GetClient()
	if jsonClient == nil || !HasMeasured(jsonClient.Measured, MeasuredDirectionMinGapNS) || HasMeasured(jsonClient.Measured, MeasuredDirectionMinWireBytes) {
		t.Fatalf("JSON collapsed presence: %s", text)
	}
	if len(fromJSON.GetPrefix().GetEntryMeasured()) != 1 || !HasMeasured(uint64(fromJSON.Prefix.EntryMeasured[0]), MeasuredPrefixPayloadBytes) || HasMeasured(uint64(fromJSON.Prefix.EntryMeasured[0]), MeasuredPrefixGapNS) {
		t.Fatalf("JSON collapsed prefix presence: %s", text)
	}

	if len(c.CSVHeader()) != len(c.CSVRecord()) || len(c.CSVHeader()) != len(c.Encode()) {
		t.Fatal("measurement export lost column alignment")
	}
	csv := map[string]string{}
	encodedRow := map[string]string{}
	for i, header := range c.CSVHeader() {
		csv[header] = c.CSVRecord()[i]
		encodedRow[header] = c.Encode()[i]
	}
	if csv["ClientMinGapNS"] != "0" || csv["ClientMinWireBytes"] != "" || csv["PrefixPayloadBytes"] != "0" || csv["PrefixGapNS"] != "" {
		t.Fatalf("CSV collapsed presence: %#v", csv)
	}
	if encodedRow["ClientMinGapNS"] == "" || encodedRow["ClientMinGapNS"] == encodedRow["ClientMinWireBytes"] || encodedRow["PrefixPayloadBytes"] == encodedRow["PrefixGapNS"] {
		t.Fatalf("d-table collapsed presence: %#v", encodedRow)
	}
	if _, err := strconv.ParseUint(csv["ClientMinGapNS"], 10, 64); err != nil {
		t.Fatal(err)
	}
}
