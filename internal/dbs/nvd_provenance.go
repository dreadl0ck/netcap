package dbs

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type nvdAcquisition struct {
	Year          int    `json:"year"`
	SHA256        string `json:"sha256"`
	AcquiredAt    string `json:"acquired_at"`
	FeedTimestamp string `json:"feed_timestamp"`
	DeclaredCount int    `json:"declared_count"`
	IndexedCount  int    `json:"indexed_count"`
}

// nvdHeader reads what a feed says about itself, which comes before its entries.
func nvdHeader(path string) (timestamp string, total int, err error) {
	f, err := openRegular(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", 0, err
	}
	defer gz.Close()
	dec := json.NewDecoder(io.LimitReader(gz, 1<<20))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return "", 0, fmt.Errorf("invalid NVD feed header")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", 0, err
		}
		if key == "vulnerabilities" {
			break
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return "", 0, err
		}
		switch key {
		case "timestamp":
			err = json.Unmarshal(value, &timestamp)
		case "totalResults":
			err = json.Unmarshal(value, &total)
		}
		if err != nil {
			return "", 0, err
		}
	}
	return timestamp, total, nil
}

func nvdAcquisitionRevision(build string, inputs []NVDInput, counts map[string]int) (string, error) {
	var observations []nvdAcquisition
	for _, input := range inputs {
		path := filepath.Join(build, nvdInputName(input.Year))
		timestamp, total, err := nvdHeader(path)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		sum, size, err := hashFile(path)
		if err != nil || sum != input.SHA256 || size != input.Size {
			return "", fmt.Errorf("NVD acquisition changed after indexing")
		}
		observations = append(observations, nvdAcquisition{Year: input.Year, SHA256: input.SHA256, AcquiredAt: info.ModTime().UTC().Format(time.RFC3339Nano),
			FeedTimestamp: timestamp, DeclaredCount: total, IndexedCount: counts[strconv.Itoa(input.Year)]})
	}
	b, err := json.Marshal(observations)
	return ";acquisition=" + string(b), err
}

func validateNVDAcquisition(source SourceEvidence, counts map[string]int, maxAge int64) error {
	_, raw, ok := strings.Cut(source.Revision, ";acquisition=")
	if !ok {
		return fmt.Errorf("NVD source lacks acquisition observations")
	}
	var observations []nvdAcquisition
	if err := decodeJSON([]byte(raw), &observations); err != nil {
		return err
	}
	if len(observations) != len(source.NVDInputs) {
		return fmt.Errorf("NVD acquisition inventory mismatch")
	}
	now := clock().UTC()
	for i, observation := range observations {
		input := source.NVDInputs[i]
		if observation.Year != input.Year || observation.SHA256 != input.SHA256 || observation.IndexedCount != counts[strconv.Itoa(input.Year)] || observation.DeclaredCount != observation.IndexedCount || observation.DeclaredCount <= 0 {
			return fmt.Errorf("NVD year %d declared/indexed count mismatch", input.Year)
		}
		acquired, err := time.Parse(time.RFC3339Nano, observation.AcquiredAt)
		if err != nil || acquired.After(now.Add(5*time.Minute)) || now.Sub(acquired) > 24*time.Hour {
			return fmt.Errorf("NVD acquisition timestamp invalid or older than 24 hours")
		}
		if i != len(observations)-1 {
			continue // only the newest feed changes every day
		}
		stamp, err := time.Parse(time.RFC3339Nano, observation.FeedTimestamp)
		if err != nil {
			stamp, err = time.Parse("2006-01-02T15:04:05.999999999", observation.FeedTimestamp)
		}
		if err != nil || stamp.After(now.Add(5*time.Minute)) || now.Sub(stamp) > time.Duration(maxAge)*time.Second {
			return fmt.Errorf("current NVD feed timestamp is invalid or exceeds policy age")
		}
	}
	return nil
}
