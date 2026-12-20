package capture

import "testing"

// A file capture replays rules from its local protobuf audit files, so every
// output that replaces them is refused, -elastic included: it passed the check
// and the replay then found no files and reported no alerts.
func TestFileRuleReplayNeedsProtobufOutput(t *testing.T) {
	if err := fileRuleReplayOutput(true, false, false, false, false, false); err != nil {
		t.Fatal(err)
	}
	for name, flags := range map[string][6]bool{
		"no proto": {false, false, false, false, false, false},
		"null":     {true, true, false, false, false, false},
		"csv":      {true, false, true, false, false, false},
		"json":     {true, false, false, true, false, false},
		"unix":     {true, false, false, false, true, false},
		"elastic":  {true, false, false, false, false, true},
	} {
		if err := fileRuleReplayOutput(flags[0], flags[1], flags[2], flags[3], flags[4], flags[5]); err == nil {
			t.Errorf("%s output accepted", name)
		}
	}
}
