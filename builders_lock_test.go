package netcap

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Release Linux binaries are compiled inside the pinned builder images, so a
// Go toolchain bump that does not republish them ships the old compiler.
func TestBuilderImagesMatchGoToolchain(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^toolchain go(\S+)$`).FindSubmatch(mod)
	if m == nil {
		m = regexp.MustCompile(`(?m)^go (\S+)$`).FindSubmatch(mod)
	}
	if m == nil {
		t.Fatal("go.mod has no toolchain or go directive")
	}
	want := string(m[1])

	raw, err := os.ReadFile("docker/builders/images.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Go string `json:"go"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	if lock.Go != want {
		t.Fatalf("docker/builders/images.lock.json go = %q, go.mod toolchain = %q: rebuild and re-pin the builder images (docs/RELEASING.md)", lock.Go, want)
	}

	for file, needle := range map[string]string{
		"docker/builders/alpine-builder.Dockerfile":     "golang:" + want + "-",
		"docker/builders/alpine-dpi-builder.Dockerfile": "golang:" + want + "-",
		"docker/builders/ubuntu-builder.Dockerfile":     "go" + want + ".linux-amd64.tar.gz",
		"docker/builders/ubuntu-dpi-builder.Dockerfile": "go" + want + ".linux-amd64.tar.gz",
	} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), needle) {
			t.Errorf("%s does not install Go %s (%q)", file, want, needle)
		}
	}
}
