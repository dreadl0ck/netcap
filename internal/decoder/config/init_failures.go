package config

import "sync"

// DecoderInitFailures keeps PostInit errors that IgnoreDecoderInitErrors let a
// decoder run past, so audit stages can report reduced coverage.
type DecoderInitFailures struct {
	mu     sync.Mutex
	byName map[string]string
}

// Record keeps the first error per decoder; nil receivers and errors are ignored.
func (f *DecoderInitFailures) Record(name string, err error) {
	if f == nil || err == nil {
		return
	}
	message := err.Error()
	if len(message) > 1024 {
		message = message[:1024]
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byName == nil {
		f.byName = map[string]string{}
	}
	if _, ok := f.byName[name]; !ok {
		f.byName[name] = message
	}
}

// Get returns the recorded error for a decoder.
func (f *DecoderInitFailures) Get(name string) (string, bool) {
	if f == nil {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	message, ok := f.byName[name]
	return message, ok
}
