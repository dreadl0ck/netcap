package rules

import "testing"

func TestEmbeddedRuleSetsLoad(t *testing.T) {
	config, err := LoadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	names, err := GetEmbeddedRuleSetNames()
	if err != nil || len(names) == 0 {
		t.Fatalf("no embedded rule sets: %v", err)
	}
	info, err := GetEmbeddedRuleSetInfo()
	if err != nil || len(info) != len(names) {
		t.Fatalf("read metadata for %d of %d embedded rule sets: %v", len(info), len(names), err)
	}
	total := 0
	for _, name := range names {
		set, ok := info[name]
		if !ok || set.Name != name {
			t.Fatalf("missing metadata for %q", name)
		}
		total += set.RuleCount
	}
	if total == 0 || total != len(config.Rules) {
		t.Fatalf("loaded %d rules; embedded metadata reports %d", len(config.Rules), total)
	}
}
