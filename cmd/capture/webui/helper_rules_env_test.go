package webui

import (
	"strings"
	"testing"
)

func TestHelperDoesNotReplayRulesTwiceFromEnvironment(t *testing.T) {
	t.Setenv("NC_RULES", "embedded")
	for _, env := range helperEnvironment() {
		if strings.HasPrefix(env, "NC_RULES=") {
			t.Fatal("helper would evaluate rules before the service replay")
		}
	}
}
