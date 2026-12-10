package software

import (
	"github.com/dreadl0ck/netcap/internal/decoder/db"
	"github.com/dreadl0ck/netcap/internal/netio"
	"github.com/dreadl0ck/netcap/internal/vulndb"
	"github.com/dreadl0ck/netcap/types"
	"github.com/gogo/protobuf/proto"
)

type snapshotIndex struct{}

func (snapshotIndex) Vulnerabilities(_, _, _ string) ([]vulndb.Vulnerability, error) {
	return []vulndb.Vulnerability{{ID: "snapshot-cve", Description: "description", Severity: "high"}}, nil
}

func (snapshotIndex) Exploits(_, _, _ string) ([]vulndb.Exploit, error) { return nil, nil }

func (snapshotIndex) Close() error { return nil }

var _ db.Index = snapshotIndex{}

type snapshotWriter struct {
	netio.AuditRecordWriter
	write func(*types.Vulnerability)
}

func (w snapshotWriter) Write(msg proto.Message) error {
	w.write(msg.(*types.Vulnerability))
	return nil
}
