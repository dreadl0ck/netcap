// Command net-dpi emits versioned per-observation ML features from Connection audits.
// Default schema v0.8 writes the frozen protocol columns only. Schema v0.9 appends
// L2/ARP, DNS lexical and causal peer-history columns produced with
// -connection-v09-context.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"

	"github.com/dreadl0ck/netcap/internal/mlfeatures"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/types"
)

type jsonFloat float64

func (v jsonFloat) MarshalJSON() ([]byte, error) {
	f := float64(v)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return []byte("null"), nil
	}
	return []byte(strconv.FormatFloat(f, 'g', -1, 64)), nil
}

type row struct {
	Schema string               `json:"schema"`
	ID     string               `json:"ID"`
	Seq    uint64               `json:"Seq"`
	Names  []string             `json:"names,omitempty"`
	Vals   []jsonFloat          `json:"vals"`
	Feat   map[string]jsonFloat `json:"features,omitempty"`
}

func main() {
	dir := flag.String("dir", "", "capture directory containing Connection.ncap.gz")
	schema := flag.String("schema", mlfeatures.SchemaV08, "feature schema: v0.8 or v0.9")
	named := flag.Bool("named", false, "include feature names and a name-to-value map")
	flag.Parse()
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "missing -dir")
		os.Exit(1)
	}
	if *schema != mlfeatures.SchemaV08 && *schema != mlfeatures.SchemaV09 {
		fmt.Fprintf(os.Stderr, "unknown schema %q\n", *schema)
		os.Exit(1)
	}
	path := filepath.Join(*dir, "Connection.ncap.gz")
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(*dir, "Connection.ncap")
	}
	r, err := netio.Open(path, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	defer r.Close()
	if _, err := r.ReadHeader(); err != nil {
		fmt.Fprintf(os.Stderr, "header: %v\n", err)
		os.Exit(1)
	}
	names := mlfeatures.Names(*schema)
	enc := json.NewEncoder(os.Stdout)
	rec := new(types.Connection)
	for {
		rec.Reset()
		if err := r.Next(rec); err != nil {
			if err == io.EOF {
				return
			}
			fmt.Fprintf(os.Stderr, "read: %v\n", err)
			os.Exit(1)
		}
		raw := mlfeatures.Vector(rec, *schema)
		vals := make([]jsonFloat, len(raw))
		for i, v := range raw {
			vals[i] = jsonFloat(v)
		}
		out := row{Schema: *schema, ID: rec.ObservationID, Seq: rec.SnapshotSequence, Vals: vals}
		if *named {
			out.Names = names
			out.Feat = make(map[string]jsonFloat, len(names))
			for i, name := range names {
				out.Feat[name] = vals[i]
			}
		}
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(os.Stderr, "write: %v\n", err)
			os.Exit(1)
		}
	}
}
