package webui

type chartLabelSet struct {
	fallbacks map[string]any
	literals  map[string]bool
}

type chartTextTemplate struct {
	Text   string         `json:"text"`
	Params map[string]any `json:"params,omitempty"`
}

func newChartLabelSet() *chartLabelSet {
	return &chartLabelSet{fallbacks: map[string]any{}, literals: map[string]bool{}}
}

func (labels *chartLabelSet) name(value, fallback string) string {
	if value != "" {
		labels.literals[value] = true
		return value
	}
	labels.fallbacks[fallback] = fallback
	return fallback
}

func (labels *chartLabelSet) label(name string) any {
	if text, ok := labels.fallbacks[name]; ok && !labels.literals[name] {
		return text
	}
	return nil
}

func ownedText(text string) any { return text }
func (labels *chartLabelSet) axisLabels() map[string]any {
	names := map[string]any{}
	for k := range labels.fallbacks {
		if v := labels.label(k); v != nil {
			names[k] = v
		}
	}
	return names
}
