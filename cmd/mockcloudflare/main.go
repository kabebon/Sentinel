// Command mockcloudflare is a mock of the Cloudflare DNS API v4 for testing Sentinel
// It keeps records in memory and injects failures through admin endpoints
// This binary is a test tool only, it must never be exposed to the public internet
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type record struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type apiResponse struct {
	Success bool       `json:"success"`
	Errors  []apiError `json:"errors"`
	Result  any        `json:"result"`
}

type mockServer struct {
	mu      sync.Mutex
	seq     int
	records map[string]record

	// Failure injection
	failMode   string
	failLeft   int
	delayMS    int
	partialAAA bool
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8777", "listen address")
	zone := flag.String("zone", "testzone", "zone id to serve")
	flag.Parse()

	s := &mockServer{records: make(map[string]record)}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/v4/zones/{zone}/dns_records", s.requireZone(*zone, s.list))
	mux.HandleFunc("POST /client/v4/zones/{zone}/dns_records", s.requireZone(*zone, s.create))
	mux.HandleFunc("PUT /client/v4/zones/{zone}/dns_records/{id}", s.requireZone(*zone, s.update))
	mux.HandleFunc("DELETE /client/v4/zones/{zone}/dns_records/{id}", s.requireZone(*zone, s.del))

	// Admin endpoints for chaos testing
	mux.HandleFunc("POST /admin/fail", s.setFail)
	mux.HandleFunc("POST /admin/delay", s.setDelay)
	mux.HandleFunc("POST /admin/partial", s.setPartial)
	mux.HandleFunc("GET /admin/records", s.dump)
	mux.HandleFunc("POST /admin/reset", s.reset)

	log.Printf("mockcloudflare listening on %s, zone %q", *listen, *zone)
	err := http.ListenAndServe(*listen, mux)
	if err != nil {
		log.Fatal(err)
	}
}

// requireZone wraps a handler and checks the zone path parameter
func (s *mockServer) requireZone(zone string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("zone") != zone {
			s.write(w, http.StatusNotFound, apiResponse{Success: false, Errors: []apiError{{Code: 7003, Message: "unknown zone"}}})
			return
		}
		next(w, r)
	}
}

// beforeRequest applies the injected delays and failures
// It returns true when the request must not proceed
func (s *mockServer) beforeRequest(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	delay := s.delayMS
	failMode := s.failMode
	failLeft := s.failLeft
	partial := s.partialAAA
	s.mu.Unlock()

	if delay > 0 {
		time.Sleep(time.Duration(delay) * time.Millisecond)
	}
	if failLeft <= 0 {
		return false
	}
	s.mu.Lock()
	if s.failLeft > 0 {
		s.failLeft--
	}
	s.mu.Unlock()

	switch failMode {
	case "500":
		s.write(w, http.StatusInternalServerError, apiResponse{Success: false, Errors: []apiError{{Code: 1100, Message: "injected server error"}}})
	case "error":
		s.write(w, http.StatusOK, apiResponse{Success: false, Errors: []apiError{{Code: 9102, Message: "injected API error"}}})
	case "timeout":
		// Simulate a hung request by blocking until the client gives up
		select {
		case <-r.Context().Done():
		}
	case "partial":
		// A or AAAA updates fail while the other succeeds, controlled from the handlers
		_ = partial
	default:
		s.write(w, http.StatusInternalServerError, apiResponse{Success: false, Errors: []apiError{{Code: 1100, Message: "injected server error"}}})
	}
	return true
}

func (s *mockServer) list(w http.ResponseWriter, r *http.Request) {
	if s.beforeRequest(w, r) {
		return
	}
	qType := r.URL.Query().Get("type")
	qName := r.URL.Query().Get("name")

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]record, 0)
	for _, rec := range s.records {
		if qType != "" && rec.Type != qType {
			continue
		}
		if qName != "" && rec.Name != qName {
			continue
		}
		out = append(out, rec)
	}
	s.write(w, http.StatusOK, apiResponse{Success: true, Result: out})
}

func (s *mockServer) create(w http.ResponseWriter, r *http.Request) {
	if s.beforeRequest(w, r) {
		return
	}
	var body record
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		s.write(w, http.StatusBadRequest, apiResponse{Success: false, Errors: []apiError{{Code: 1004, Message: "bad body"}}})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	body.ID = "rec-" + strconv.Itoa(s.seq)
	if s.partialAAA && body.Type == "AAAA" {
		s.write(w, http.StatusInternalServerError, apiResponse{Success: false, Errors: []apiError{{Code: 1100, Message: "injected AAAA failure"}}})
		return
	}
	s.records[body.ID] = body
	s.write(w, http.StatusOK, apiResponse{Success: true, Result: body})
}

func (s *mockServer) update(w http.ResponseWriter, r *http.Request) {
	if s.beforeRequest(w, r) {
		return
	}
	id := r.PathValue("id")
	var body record
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		s.write(w, http.StatusBadRequest, apiResponse{Success: false, Errors: []apiError{{Code: 1004, Message: "bad body"}}})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.records[id]
	if !ok {
		s.write(w, http.StatusNotFound, apiResponse{Success: false, Errors: []apiError{{Code: 81044, Message: "record not found"}}})
		return
	}
	if s.partialAAA && body.Type == "AAAA" && existing.Type == "AAAA" {
		s.write(w, http.StatusInternalServerError, apiResponse{Success: false, Errors: []apiError{{Code: 1100, Message: "injected AAAA failure"}}})
		return
	}
	body.ID = id
	s.records[id] = body
	s.write(w, http.StatusOK, apiResponse{Success: true, Result: body})
}

func (s *mockServer) del(w http.ResponseWriter, r *http.Request) {
	if s.beforeRequest(w, r) {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, id)
	s.write(w, http.StatusOK, apiResponse{Success: true})
}

func (s *mockServer) setFail(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")
	count, _ := strconv.Atoi(r.URL.Query().Get("count"))
	if count <= 0 {
		count = 1
	}
	s.mu.Lock()
	s.failMode = mode
	s.failLeft = count
	s.mu.Unlock()
	s.write(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *mockServer) setDelay(w http.ResponseWriter, r *http.Request) {
	ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
	s.mu.Lock()
	s.delayMS = ms
	s.mu.Unlock()
	s.write(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *mockServer) setPartial(w http.ResponseWriter, r *http.Request) {
	on := r.URL.Query().Get("on") == "true"
	s.mu.Lock()
	s.partialAAA = on
	s.mu.Unlock()
	s.write(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *mockServer) dump(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]record, 0, len(s.records))
	for _, rec := range s.records {
		out = append(out, rec)
	}
	s.write(w, http.StatusOK, out)
}

func (s *mockServer) reset(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.records = make(map[string]record)
	s.failMode = ""
	s.failLeft = 0
	s.delayMS = 0
	s.partialAAA = false
	s.mu.Unlock()
	s.write(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *mockServer) write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
