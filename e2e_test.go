package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func connect(t *testing.T, url, token string) (*mcp.ClientSession, error) {
	transport := &mcp.StreamableClientTransport{
		Endpoint:   url,
		HTTPClient: &http.Client{Transport: bearerTransport{token}},
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	return c.Connect(context.Background(), transport, nil)
}

func resultText(t *testing.T, r *mcp.CallToolResult) string {
	t.Helper()
	var sb strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func TestEndToEnd(t *testing.T) {
	l := testLogin(t)
	l.Name, l.Description = "box", "test box"
	srv := httptest.NewServer(newHandler(&Config{Secret: "s3cret", Logins: []Login{*l}}))
	defer srv.Close()

	if _, err := connect(t, srv.URL, "wrong"); err == nil {
		t.Fatal("connected with wrong secret")
	}

	cs, err := connect(t, srv.URL, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	ctx := context.Background()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_logins"})
	if err != nil || res.IsError {
		t.Fatalf("list_logins: %v %+v", err, res)
	}
	text := resultText(t, res)
	if !strings.Contains(text, "box") || strings.Contains(text, l.KeyFile) || strings.Contains(text, l.Host) {
		t.Errorf("list_logins output wrong or leaks details: %s", text)
	}

	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"login": "box", "command": "echo hello; exit 2"}})
	if err != nil || res.IsError {
		t.Fatalf("exec: %v %+v", err, res)
	}
	var out ExecResult
	if err := json.Unmarshal([]byte(resultText(t, res)), &out); err != nil || out.Stdout != "hello\n" || out.ExitCode != 2 {
		t.Errorf("exec result: %+v %v", out, err)
	}

	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"login": "nope", "command": "id"}})
	if err == nil && !res.IsError {
		t.Error("unknown login did not error")
	}
}

func TestConcurrencyCapQueues(t *testing.T) {
	l := testLogin(t)
	l.Name = "box"
	srv := httptest.NewServer(newHandler(&Config{Secret: "s", MaxConcurrent: 1, Logins: []Login{*l}}))
	defer srv.Close()
	cs, err := connect(t, srv.URL, "s")
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	results := make(chan ExecResult, 2)
	for range 2 {
		go func() {
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"login": "box", "command": "sleep 1"}})
			var out ExecResult
			if err == nil {
				json.Unmarshal([]byte(resultText(t, res)), &out)
			}
			results <- out
		}()
	}
	a, b := <-results, <-results
	if max(a.QueuedSeconds, b.QueuedSeconds) < 0.5 {
		t.Errorf("second command was not queued: %v %v", a.QueuedSeconds, b.QueuedSeconds)
	}
}

func TestClientCancelKillsCommandAndFreesSlot(t *testing.T) {
	l := testLogin(t)
	l.Name = "box"
	srv := httptest.NewServer(newHandler(&Config{Secret: "s", MaxConcurrent: 1, Logins: []Login{*l}}))
	defer srv.Close()
	cs, err := connect(t, srv.URL, "s")
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		cs.CallTool(ctx, &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"login": "box", "command": "sleep 30 & echo $! > " + pidFile + "; wait"}})
	}()
	pid := readPID(t, pidFile)
	cancel()
	if !processGone(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("remote process %d survived the cancel", pid)
	}

	start := time.Now()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"login": "box", "command": "echo ok"}})
	if err != nil || res.IsError || time.Since(start) > 5*time.Second {
		t.Errorf("slot not freed: %v %v after %v", err, res, time.Since(start))
	}
}
