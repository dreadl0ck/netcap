package file

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	decoderconfig "github.com/dreadl0ck/netcap/internal/decoder/config"
	"github.com/dreadl0ck/netcap/internal/decoder/core"
)

func TestStoredBytesAreLimitedPerCapture(t *testing.T) {
	cfg, oldConfig, oldDecoderConfig, oldWriter := GetDefaultConfig(), GetGlobalConfig(), decoderconfig.Instance, Decoder.Writer
	cfg.FileExtraction.SizeLimits.MaxTotalBytes = 100
	SetGlobalConfig(cfg)
	Decoder.Writer = &savedFileWriter{}
	t.Cleanup(func() {
		SetGlobalConfig(oldConfig)
		decoderconfig.Instance, Decoder.Writer = oldDecoderConfig, oldWriter
		ResetDedupCache()
	})
	for range 2 { // the total starts again with every capture
		out := t.TempDir()
		decoderconfig.Instance = &decoderconfig.Config{Out: out, FileStorage: "files"}
		ResetDedupCache()
		if err := StartAnalysis(out, "total"); err != nil {
			t.Fatal(err)
		}
		save := func(letter string) error {
			return SaveFileEnhanced(&core.ConversationInfo{Ident: "flow"}, "test", letter, nil, []byte(strings.Repeat(letter, 40)), nil, "", "", 0, "", "", "HTTP")
		}
		for _, letter := range []string{"a", "a", "b"} { // a duplicate takes no space
			if err := save(letter); err != nil {
				t.Errorf("below the total: %v", err)
			}
		}
		if err := save("c"); !errors.Is(err, ErrArtifactLimit) {
			t.Errorf("above the total: %v", err)
		}
		FinishAnalysis()
		stored := 0
		_ = filepath.WalkDir(filepath.Join(out, "files"), func(_ string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				stored++
			}
			return err
		})
		if stored != 2 {
			t.Errorf("%d stored files", stored)
		}
	}
}
