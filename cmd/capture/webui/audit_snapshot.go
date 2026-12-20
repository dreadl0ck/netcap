package webui

import (
	"os"
	"time"

	"github.com/dreadl0ck/netcap/internal/netio"
)

type committedAuditInfo struct {
	os.FileInfo
	commit netio.AuditCommit
}

func (i committedAuditInfo) Size() int64        { return i.commit.Bytes }
func (i committedAuditInfo) ModTime() time.Time { return time.Unix(0, i.commit.Bytes) }

func auditSnapshotInfo(file *os.File, info os.FileInfo) (os.FileInfo, error) {
	commit, err := netio.ReadAuditCommit(file)
	if err != nil {
		return nil, err
	}
	if commit == nil {
		return info, nil
	}
	return committedAuditInfo{FileInfo: info, commit: *commit}, nil
}

func rawAuditInfo(info os.FileInfo) os.FileInfo {
	if live, ok := info.(committedAuditInfo); ok {
		return live.FileInfo
	}
	return info
}

func sameAuditSnapshot(a, b os.FileInfo, allowGrowth bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if !os.SameFile(rawAuditInfo(a), rawAuditInfo(b)) {
		return false
	}
	left, liveA := a.(committedAuditInfo)
	right, liveB := b.(committedAuditInfo)
	if liveA || liveB {
		if !liveA || !liveB || left.commit.Generation != right.commit.Generation {
			return false
		}
		if allowGrowth {
			return left.Size() >= right.Size()
		}
		return left.Size() == right.Size()
	}
	return a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func auditSnapshotStillAvailable(file *os.File, expected os.FileInfo) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	actual, err := auditSnapshotInfo(file, info)
	return err == nil && sameAuditSnapshot(actual, expected, true)
}
