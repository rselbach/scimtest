package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxTrafficEntries    = 100
	maxTrafficTotalBytes = 4 << 20
)

// trafficLog is a bounded ring of rendered RP interaction transcripts backing
// the in-app Traffic view.
type trafficLog struct {
	mu         sync.Mutex
	entries    []string
	totalBytes int
}

func (t *trafficLog) add(entry string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(entry) > maxTrafficTotalBytes {
		entry = entry[:maxTrafficTotalBytes] + "\n... [truncated]"
	}
	t.entries = append(t.entries, entry)
	t.totalBytes += len(entry)
	for len(t.entries) > maxTrafficEntries || (len(t.entries) > 1 && t.totalBytes > maxTrafficTotalBytes) {
		t.totalBytes -= len(t.entries[0])
		t.entries = t.entries[1:]
	}
}

// snapshot returns the recorded transcripts, newest first.
func (t *trafficLog) snapshot() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]string, len(t.entries))
	for i, entry := range t.entries {
		out[len(t.entries)-1-i] = entry
	}
	return out
}

func (t *trafficLog) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = nil
	t.totalBytes = 0
}

type trafficEntryView struct {
	Key         string
	Time        string
	Method      string
	Path        string
	Status      string
	StatusClass string
	IsError     bool
	Protocol    string
	Raw         string
}

func parseTrafficEntry(raw string, index int) trafficEntryView {
	sum := sha256.Sum256([]byte(raw))
	entry := trafficEntryView{
		Key:         hex.EncodeToString(sum[:8]) + "-" + strconv.Itoa(index),
		Protocol:    "HTTP",
		StatusClass: "synced",
		Raw:         raw,
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "=====") {
		header := strings.Trim(strings.TrimSpace(lines[0]), "= ")
		fields := strings.Fields(header)
		if len(fields) > 0 {
			if ts, err := time.Parse(time.RFC3339, fields[len(fields)-1]); err == nil {
				entry.Time = ts.Local().Format("15:04:05")
			}
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if entry.Method == "" {
			for _, method := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE "} {
				if strings.HasPrefix(trimmed, method) {
					parts := strings.Fields(trimmed)
					if len(parts) >= 2 {
						entry.Method = parts[0]
						entry.Path = parts[1]
					}
					break
				}
			}
		}
		if entry.Status == "" && strings.HasPrefix(trimmed, "HTTP ") {
			entry.Status = strings.TrimPrefix(trimmed, "HTTP ")
			if codeParts := strings.Fields(entry.Status); len(codeParts) > 0 {
				if code, err := strconv.Atoi(codeParts[0]); err == nil && code >= 400 {
					entry.IsError = true
					entry.StatusClass = "error"
				}
			}
		}
	}
	lowerPath := strings.ToLower(entry.Path)
	lowerRaw := strings.ToLower(raw)
	switch {
	case strings.Contains(lowerPath, "/oidc/") || strings.Contains(lowerPath, "openid-configuration") || strings.Contains(lowerRaw, "back-channel logout"):
		entry.Protocol = "OIDC"
	case strings.Contains(lowerPath, "/saml/") || strings.Contains(lowerRaw, "saml logout"):
		entry.Protocol = "SAML"
	case strings.Contains(lowerPath, "/scim/"):
		entry.Protocol = "SCIM"
	}
	if entry.Method == "" {
		entry.Method = "FLOW"
	}
	if entry.Path == "" && len(lines) > 0 {
		entry.Path = strings.Trim(strings.TrimSpace(lines[0]), "= ")
	}
	return entry
}

func (a *webApp) handleTraffic(w http.ResponseWriter, r *http.Request) {
	globalState, err := loadState()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	environmentID, err := requestEnvironmentID(r, globalState)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	state := globalState
	var activeEnvironment app
	if environmentID != "" {
		activeEnvironment, _ = appByID(globalState.Apps, environmentID)
		state, err = loadStateForApp(environmentID)
		if err == nil {
			state, err = stateForApp(state, environmentID)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rememberEnvironment(w, environmentID)
	} else {
		state.Config.SCIMDisabled = true
	}

	rawEntries := a.traffic.snapshot()
	entries := make([]trafficEntryView, 0, len(rawEntries))
	for i, raw := range rawEntries {
		entries = append(entries, parseTrafficEntry(raw, i))
	}
	returnTo := "/traffic"
	if environmentID != "" {
		returnTo = "/traffic?environment=" + environmentID
	}
	data := trafficPageData{
		shellView: a.buildShellView(r, globalState, state, activeEnvironment, "traffic", "/traffic", returnTo),
		Entries:   entries,
		RecordOn:  a.trafficRecordEnabled(),
		SecretsOn: a.debugSecretsEnabled(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.ExecuteTemplate(w, "traffic.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

type trafficPageData struct {
	shellView
	Entries   []trafficEntryView
	RecordOn  bool
	SecretsOn bool
}

func (a *webApp) handleTrafficSettings(w http.ResponseWriter, r *http.Request) {
	a.trafficRecord.Store(r.FormValue("record") == "on")
	// Raw credentials are only ever exposed when recording is also on.
	a.debugSecrets.Store(r.FormValue("record") == "on" && r.FormValue("record_secrets") == "on")
	target := "/traffic"
	if env := strings.TrimSpace(r.FormValue("environment")); env != "" {
		target += "?environment=" + env
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (a *webApp) handleTrafficClear(w http.ResponseWriter, r *http.Request) {
	a.traffic.clear()
	target := "/traffic"
	if env := strings.TrimSpace(r.FormValue("environment")); env != "" {
		target += "?environment=" + env
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
