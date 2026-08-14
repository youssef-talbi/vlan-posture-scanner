package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// action is the interface the viewer needs into the scanner.
type ScanRunner interface {
	// Validate checks a proposed config file and returns a human-readable error if it would not scan cleanly.
	Validate(configPath string) error
	// Run scans the given segments (empty means all enabled) and streams progress lines to w.
	Run(ctx context.Context, configPath string, scopes []string, w io.Writer) error
}

// writeGuard holds the per-session token and enforces the checks that make state-changing requests safe on an unauthenticated local server.
type writeGuard struct {
	token string
}

func newWriteGuard() *writeGuard {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// A predictable token is worse than none.
		panic("webui: could not generate session token: " + err.Error())
	}
	return &writeGuard{token: hex.EncodeToString(b)}
}

// check rejects any state-changing request that a hostile page could have caused a browser to send.
func (g *writeGuard) check(r *http.Request) error {
	if r.Method != http.MethodPost {
		return fmt.Errorf("state-changing requests must use POST")
	}

	origin := r.Header.Get("Origin")
	if origin != "" && !isLocalOrigin(origin) {
		return fmt.Errorf("request origin %q is not local", origin)
	}

	got := r.Header.Get("X-Session-Token")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(g.token)) != 1 {
		return fmt.Errorf("missing or invalid session token")
	}
	return nil
}

func isLocalOrigin(origin string) bool {
	// Origin is scheme://host[:port]; we only ever serve http on loopback, so anything else is foreign.
	for _, prefix := range []string{"http://127.0.0.1", "http://localhost", "http://[::1]"} {
		if origin == prefix || hasHostPrefix(origin, prefix) {
			return true
		}
	}
	return false
}

func hasHostPrefix(origin, prefix string) bool {
	if len(origin) <= len(prefix) {
		return false
	}
	// Accept only "prefix:" (a port follows), never "prefixEVIL".
	return origin[:len(prefix)] == prefix && origin[len(prefix)] == ':'
}

// runState serialises scans and holds the handle used to stop one. A
// scan can take minutes across a large segment, so an operator who
// spots a mistake needs a way out that is not killing the process.
type runState struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
}

func (s *runState) begin(cancel context.CancelFunc) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return false
	}
	s.running = true
	s.cancel = cancel
	return true
}

func (s *runState) end() {
	s.mu.Lock()
	s.running = false
	s.cancel = nil
	s.mu.Unlock()
}

// stop cancels the running scan, if there is one.
func (s *runState) stop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.cancel == nil {
		return false
	}
	s.cancel()
	return true
}

// ---------- handlers ----------

// handleConfig (GET) returns the editable segments and profile list.
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if s.ConfigPath == "" {
		http.Error(w, "no config file is associated with this viewer", http.StatusNotImplemented)
		return
	}
	doc, err := loadConfigDoc(s.ConfigPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, doc.payload(s.ConfigPath))
}

// handleSaveSegment (POST) adds or edits one segment, validating the whole resulting config before committing it.
func (s *Server) handleSaveSegment(w http.ResponseWriter, r *http.Request) {
	if err := s.writes.check(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.ConfigPath == "" {
		http.Error(w, "no config file is associated with this viewer", http.StatusNotImplemented)
		return
	}

	var body struct {
		Original string      `json:"original"`
		Segment  segmentForm `json:"segment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "could not read the submitted segment", http.StatusBadRequest)
		return
	}

	if err := validateForm(body.Segment); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	doc, err := loadConfigDoc(s.ConfigPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	entry := formToScope(body.Segment)
	doc.Scopes = upsertScope(doc.Scopes, body.Original, entry)

	if err := s.commit(doc); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]string{"status": "saved", "name": body.Segment.Name})
}

// handleDeleteSegment (POST) removes a segment by name.
func (s *Server) handleDeleteSegment(w http.ResponseWriter, r *http.Request) {
	if err := s.writes.check(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.ConfigPath == "" {
		http.Error(w, "no config file is associated with this viewer", http.StatusNotImplemented)
		return
	}

	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		http.Error(w, "which segment?", http.StatusBadRequest)
		return
	}

	doc, err := loadConfigDoc(s.ConfigPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	kept := doc.Scopes[:0]
	found := false
	for _, sc := range doc.Scopes {
		if str(sc["name"]) == body.Name {
			found = true
			continue
		}
		kept = append(kept, sc)
	}
	if !found {
		http.Error(w, fmt.Sprintf("no segment named %q", body.Name), http.StatusNotFound)
		return
	}
	doc.Scopes = kept

	if err := s.commit(doc); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]string{"status": "deleted", "name": body.Name})
}

// commit validates the edited config by writing it to a temporary file and running the scanner's own validation over it.
func (s *Server) commit(doc *configDoc) error {
	if s.Runner == nil {
		// No validator wired in; save directly.
		return doc.save(s.ConfigPath)
	}

	tmp := s.ConfigPath + ".validate"
	if err := doc.save(tmp); err != nil {
		return err
	}
	defer removeQuiet(tmp)

	if err := s.Runner.Validate(tmp); err != nil {
		return fmt.Errorf("this change would break the config: %w", err)
	}
	return doc.save(s.ConfigPath)
}

// handleScan (POST) runs a scan and streams progress to the browser as newline-delimited text.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if err := s.writes.check(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.Runner == nil || s.ConfigPath == "" {
		http.Error(w, "scanning is not available from this viewer", http.StatusNotImplemented)
		return
	}

	// A scan should not run forever and pin the single run slot; a
	// generous ceiling still frees it if something hangs. The cancel
	// is registered so the stop endpoint can reach this scan.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()

	if !s.run.begin(cancel) {
		http.Error(w, "a scan is already running", http.StatusConflict)
		return
	}
	defer s.run.end()

	var body struct {
		Scopes []string `json:"scopes"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	fw := &flushWriter{w: w, f: flusher}
	fmt.Fprintf(fw, "starting scan...\n")
	err := s.Runner.Run(ctx, s.ConfigPath, body.Scopes, fw)
	if err != nil {
		if ctx.Err() == context.Canceled {
			fmt.Fprintf(fw, "\nscan stopped. Nothing was saved, so the previous results are untouched.\n")
			return
		}
		fmt.Fprintf(fw, "\nscan ended with error: %v\n", err)
		return
	}
	fmt.Fprintf(fw, "\ndone\n")
}

// handleScanStop cancels a running scan. Partial results are discarded
// rather than saved: a half-finished scan would show every endpoint it
// never reached as having disappeared, and the next comparison would
// report those as fixed.
func (s *Server) handleScanStop(w http.ResponseWriter, r *http.Request) {
	if err := s.writes.check(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if s.Runner == nil {
		http.Error(w, "scanning is not available from this viewer", http.StatusNotImplemented)
		return
	}
	if !s.run.stop() {
		http.Error(w, "no scan is running", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]string{"status": "stopping"})
}

// flushWriter pushes each write to the client immediately so progress appears live rather than buffering until the scan finishes.
type flushWriter struct {
	w io.Writer
	f http.Flusher
}

func (fw *flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	fw.f.Flush()
	return n, err
}

// ---------- validation and small helpers ----------

func validateForm(f segmentForm) error {
	if len(f.Name) == 0 || len(f.Name) > 60 {
		return fmt.Errorf("give the segment a name (1-60 characters)")
	}
	for _, r := range f.Name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == ' '
		if !ok {
			return fmt.Errorf("the name may use letters, numbers, spaces, hyphens and underscores only")
		}
	}
	if f.CIDR == "" {
		return fmt.Errorf("enter a network range, e.g. 10.20.5.0/24")
	}
	// Deeper validation (valid CIDR.
	return nil
}

// upsertScope replaces the segment named by original, or appends when original is empty or not found.
func upsertScope(scopes []map[string]interface{}, original string, entry map[string]interface{}) []map[string]interface{} {
	if original != "" {
		for i, sc := range scopes {
			if str(sc["name"]) == original {
				scopes[i] = entry
				return scopes
			}
		}
	}
	return append(scopes, entry)
}

func removeQuiet(path string) {
	_ = os.Remove(path)
}
