package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Cursor          string         `json:"cursor"`
		ProtocolVersion string         `json:"protocolVersion"`
		Meta            map[string]any `json:"_meta"`
	} `json:"params"`
}

// requestLog lists the requests of a client: method, MCP method and cursor.
type requestLog struct {
	mu      sync.Mutex
	entries []string
}

func (l *requestLog) add(entry string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, entry)
}

// take returns the entries and starts a new log.
func (l *requestLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.entries
	l.entries = nil
	return entries
}

func newClient(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body request)) (*Client, *requestLog) {
	t.Helper()
	log := &requestLog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body request
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode request: %v", err)
			}
		}
		log.add(strings.TrimSpace(r.Method + " " + body.Method + " " + body.Params.Cursor))
		handler(w, r, body)
	}))
	t.Cleanup(server.Close)
	return &Client{HTTP: server.Client(), URL: server.URL, Version: "test", MaxBytes: 1000}, log
}

func answer(w http.ResponseWriter, body request, result string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, body.ID, result)
}

func names(t *testing.T, offered []json.RawMessage) []string {
	t.Helper()
	var got []string
	for _, tool := range (&Approved{}).Compare(offered) {
		got = append(got, tool.Name)
	}
	return got
}

func TestListWithoutHandshake(t *testing.T) {
	t.Parallel()
	client, log := newClient(t, func(w http.ResponseWriter, r *http.Request, body request) {
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != body.Method ||
			body.Params.Meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" ||
			body.Params.Meta["io.modelcontextprotocol/clientCapabilities"] == nil {
			t.Errorf("headers = %v, _meta = %v", r.Header, body.Params.Meta)
		}
		if body.Params.Cursor == "" {
			answer(w, body, `{"resultType":"complete","tools":[{"name":"a"}],"nextCursor":"page-2"}`)
			return
		}
		answer(w, body, `{"resultType":"complete","tools":[{"name":"b"}]}`)
	})
	offered, err := client.List(context.Background())
	if err != nil || !slices.Equal(names(t, offered), []string{"a", "b"}) {
		t.Fatalf("List() = %s, %v", offered, err)
	}
	want := []string{"POST tools/list", "POST tools/list page-2"}
	if got := log.take(); !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

func TestListWithHandshake(t *testing.T) {
	t.Parallel()
	client, log := newClient(t, func(w http.ResponseWriter, r *http.Request, body request) {
		inSession := r.Header.Get("Mcp-Session-Id") == "session-1" && r.Header.Get("MCP-Protocol-Version") == "2025-06-18"
		switch {
		case body.Method == "initialize" && body.Params.ProtocolVersion == "2025-11-25":
			w.Header().Set("Mcp-Session-Id", "session-1")
			answer(w, body, `{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"x","version":"1"}}`)
		case !inSession:
			http.Error(w, "Bad Request: no session", http.StatusBadRequest)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusMethodNotAllowed)
		case body.Method == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"a\"}]}}\n\n", body.ID)
		}
	})
	handshake := []string{"POST initialize", "POST notifications/initialized", "POST tools/list", "DELETE"}
	for _, want := range [][]string{
		append([]string{"POST tools/list"}, handshake...),
		handshake, // it remembers what the server speaks
	} {
		offered, err := client.List(context.Background())
		if err != nil || !slices.Equal(names(t, offered), []string{"a"}) {
			t.Fatalf("List() = %s, %v", offered, err)
		}
		if got := log.take(); !slices.Equal(got, want) {
			t.Errorf("requests = %q, want %q", got, want)
		}
	}
}

func TestListFindsAnUpgradedServer(t *testing.T) {
	t.Parallel()
	client, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request, body request) {
		if body.Method == "initialize" {
			http.Error(w, "unknown method", http.StatusNotFound)
			return
		}
		answer(w, body, `{"tools":[]}`)
	})
	client.needsHandshake.Store(true)
	if _, err := client.List(context.Background()); err == nil {
		t.Error("the first List() error = nil, want the failed handshake")
	}
	if _, err := client.List(context.Background()); err != nil {
		t.Errorf("the second List() error = %v", err)
	}
}

func TestListFailures(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		handler func(w http.ResponseWriter, body request)
		want    string
	}{
		"HTTP error": {func(w http.ResponseWriter, _ request) { w.WriteHeader(http.StatusBadGateway) }, "502 Bad Gateway"},
		"RPC error": {func(w http.ResponseWriter, body request) {
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"broken\u001b[2J"}}`, body.ID)
		}, `error -32603: "broken\x1b[2J"`},
		"not JSON": {func(w http.ResponseWriter, _ request) { _, _ = io.WriteString(w, "<html>") }, "invalid JSON-RPC message"},
		"no tools": {func(w http.ResponseWriter, body request) { answer(w, body, `{"protocolVersion":"x"}`) }, "no list of tools"},
		"endless list": {func(w http.ResponseWriter, body request) {
			answer(w, body, `{"protocolVersion":"x","tools":[],"nextCursor":"again"}`)
		}, "more than 100 pages"},
		"too large": {func(w http.ResponseWriter, body request) {
			answer(w, body, `{"tools":["`+strings.Repeat("x", 1000)+`"]}`)
		}, "response too large"},
	} {
		client, _ := newClient(t, func(w http.ResponseWriter, _ *http.Request, body request) { test.handler(w, body) })
		if offered, err := client.List(context.Background()); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: List() = %s, %v, want %q", name, offered, err, test.want)
		}
	}
}

func TestListStopsIfTheServerDoesNotAnswer(t *testing.T) {
	t.Parallel()
	client, log := newClient(t, func(_ http.ResponseWriter, r *http.Request, _ request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := client.List(ctx); err == nil {
		t.Error("List() error = nil")
	}
	if got := log.take(); len(got) != 1 {
		t.Errorf("requests = %q, want no second attempt", got)
	}
}

func TestInstructions(t *testing.T) {
	t.Parallel()
	notFound := func(w http.ResponseWriter, body request) {
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"unknown method"}}`, body.ID)
	}
	for name, test := range map[string]struct {
		handshake bool // List has found out that the server needs it
		answers   map[string]string
		want      string
		wantErr   string
		requests  []string
	}{
		"without handshake": {false, map[string]string{"server/discover": `{"instructions":"Use a."}`}, "Use a.", "", []string{"POST server/discover"}},
		"with handshake": {true, map[string]string{"initialize": `{"protocolVersion":"x","instructions":"Use a."}`}, "Use a.", "",
			[]string{"POST initialize", "DELETE"}},
		"older server that needs no handshake": {false, map[string]string{"initialize": `{"protocolVersion":"x","instructions":"Use a."}`}, "Use a.", "",
			[]string{"POST server/discover", "POST initialize", "DELETE"}},
		"none":     {false, map[string]string{"server/discover": `{"Instructions":"Use b."}`}, "", "", []string{"POST server/discover"}},
		"no text":  {false, map[string]string{"server/discover": `{"instructions":["Use a."]}`}, "", "cannot unmarshal", []string{"POST server/discover"}},
		"no reply": {false, nil, "", "unknown method", []string{"POST server/discover", "POST initialize"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, log := newClient(t, func(w http.ResponseWriter, r *http.Request, body request) {
				if result, ok := test.answers[body.Method]; ok {
					w.Header().Set("Mcp-Session-Id", map[string]string{"initialize": "session-1"}[body.Method])
					answer(w, body, result)
				} else if r.Method == http.MethodPost {
					notFound(w, body)
				}
			})
			client.needsHandshake.Store(test.handshake)
			got, err := client.Instructions(context.Background())
			if got != test.want || (err == nil) != (test.wantErr == "") || err != nil && !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("Instructions() = %q, %v", got, err)
			}
			if requests := log.take(); !slices.Equal(requests, test.requests) {
				t.Errorf("requests = %q, want %q", requests, test.requests)
			}
		})
	}
}
