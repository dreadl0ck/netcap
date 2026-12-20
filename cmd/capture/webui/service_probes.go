//go:build !appstore

package webui

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/dreadl0ck/netcap/internal/enrichment"
	"github.com/dreadl0ck/netcap/internal/resolvers"
	"github.com/dreadl0ck/netcap/internal/servicesignatures"
)

func retiredServiceProbes(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "Legacy service probes are retired; use GET /api/service-signatures", http.StatusGone)
}

func (s *Server) handleServiceProbes(w http.ResponseWriter, r *http.Request) {
	retiredServiceProbes(w, r)
}
func (s *Server) handleServiceProbeRouter(w http.ResponseWriter, r *http.Request) {
	retiredServiceProbes(w, r)
}
func (s *Server) handleTestServiceProbe(w http.ResponseWriter, r *http.Request) {
	retiredServiceProbes(w, r)
}
func (s *Server) handleExportServiceProbes(w http.ResponseWriter, r *http.Request) {
	retiredServiceProbes(w, r)
}
func (s *Server) handleImportServiceProbes(w http.ResponseWriter, r *http.Request) {
	retiredServiceProbes(w, r)
}

func (s *Server) handleServiceSignatures(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Read-only catalogue", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(serviceSignatureCatalogue(enrichment.Root(resolvers.ConfigRootPath), enrichment.SigningRoot(), time.Now()))
}

func serviceSignatureCatalogue(root string, trust ed25519.PublicKey, now time.Time) map[string]any {
	e, err := enrichment.LoadServiceSignatures(root, trust, now)
	response := map[string]any{"catalogue": e.Catalogue(), "inventory": e.Inventory("installed-catalogue", err), "source": "external", "degraded": err != nil}
	if err != nil {
		response["warning"] = err.Error()
		response["source"] = "builtin"
	}
	user, userErr := servicesignatures.LoadUser(userSignaturePath())
	response["user"] = user
	if userErr != nil {
		response["userWarning"] = userErr.Error()
	}
	return response
}

// userSignaturePath is a variable so tests can use a temporary directory.
var userSignaturePath = func() string {
	return filepath.Join(resolvers.ConfigRootPath, servicesignatures.UserFileName)
}

var userSignatureMu sync.Mutex

// handleUserServiceSignatures adds or replaces (POST) and deletes (DELETE ?id=)
// operator signatures. They apply to captures started afterwards.
func (s *Server) handleUserServiceSignatures(w http.ResponseWriter, r *http.Request) {
	if s.isServiceMode {
		http.Error(w, "User service signatures are not editable in service mode", http.StatusForbidden)
		return
	}
	userSignatureMu.Lock()
	defer userSignatureMu.Unlock()
	path := userSignaturePath()
	current, err := servicesignatures.LoadUser(path)
	if err != nil {
		http.Error(w, "Existing user signatures are invalid: "+err.Error(), http.StatusConflict)
		return
	}
	switch r.Method {
	case http.MethodPost:
		var input struct {
			Signature servicesignatures.UserSignature `json:"signature"`
			Replace   string                          `json:"replace,omitempty"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		d.DisallowUnknownFields()
		if err := d.Decode(&input); err != nil {
			http.Error(w, "Invalid request: "+err.Error(), http.StatusBadRequest)
			return
		}
		next, replaced := make([]servicesignatures.UserSignature, 0, len(current)+1), false
		for _, sig := range current {
			if input.Replace != "" && sig.ID == input.Replace {
				next, replaced = append(next, input.Signature), true
				continue
			}
			next = append(next, sig)
		}
		if input.Replace != "" && !replaced {
			http.Error(w, "Signature "+input.Replace+" does not exist", http.StatusNotFound)
			return
		}
		if !replaced {
			next = append(next, input.Signature)
		}
		current = next
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		next := slices.DeleteFunc(slices.Clone(current), func(sig servicesignatures.UserSignature) bool { return sig.ID == id })
		if len(next) == len(current) {
			http.Error(w, "Signature "+id+" does not exist", http.StatusNotFound)
			return
		}
		current = next
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := servicesignatures.SaveUser(path, current); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	RespondJSON(w, http.StatusOK, map[string]any{"user": current})
}

// handleTestServiceSignature matches one signature against a sample greeting.
func (s *Server) handleTestServiceSignature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var input struct {
		Signature servicesignatures.UserSignature `json:"signature"`
		Banner    string                          `json:"banner"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		http.Error(w, "Invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}
	result, ok, err := servicesignatures.TestUser(input.Signature, []byte(input.Banner))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	RespondJSON(w, http.StatusOK, map[string]any{"matched": ok, "product": result.Product, "version": result.Version})
}

func (s *Server) handleServiceSignatureStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Read-only capture diagnostics", http.StatusMethodNotAllowed)
		return
	}
	dir, ok := s.behaviorDirectory(w, r)
	if !ok {
		return
	}
	i, err := servicesignatures.ReadInventory(filepath.Join(dir, servicesignatures.InventoryFileName))
	if errors.Is(err, os.ErrNotExist) {
		RespondJSON(w, http.StatusOK, servicesignatures.UnavailableInventory("not-recorded", "This capture has no recorded service signature inventory; its source and coverage are unknown"))
		return
	}
	if err != nil {
		http.Error(w, "Invalid recorded service signature inventory: "+err.Error(), http.StatusInternalServerError)
		return
	}
	RespondJSON(w, http.StatusOK, i)
}
