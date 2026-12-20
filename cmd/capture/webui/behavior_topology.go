package webui

import (
	"net/http"
	"path/filepath"
	"strconv"

	"github.com/dreadl0ck/netcap/internal/behavior"
)

func (s *Server) handleBehaviorTopology(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dir, ok := s.behaviorDirectory(w, r)
	if !ok {
		return
	}
	var snapshot behavior.Snapshot
	if engine := s.activeBehavior(dir); engine != nil {
		snapshot = engine.Snapshot()
	} else {
		var err error
		snapshot, err = behavior.ReadSnapshot(filepath.Join(dir, "Behavior.json"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("maxNodes"))
	topology := behavior.BuildTopology(snapshot, limit, r.URL.Query().Get("scope"))
	RespondJSON(w, http.StatusOK, topology)
}
