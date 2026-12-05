package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestConfigValidation(t *testing.T) {
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if _, err := loadConfig(write(`{"secret":"","logins":[]}`)); err == nil {
		t.Error("empty secret accepted")
	}
	if _, err := loadConfig(write(`{"secret":"x","logins":[{"name":"a"}]}`)); err == nil {
		t.Error("incomplete login accepted")
	}
	ok := `{"secret":"x","logins":[{"name":"a","host":"h","user":"u","key_file":"k","host_key":"hk"}]}`
	c, err := loadConfig(write(ok))
	if err != nil || c.Logins[0].Port != 22 || c.Listen != "127.0.0.1:8080" {
		t.Errorf("defaults wrong: %v %+v", err, c)
	}
}

func TestBearerAuth(t *testing.T) {
	h := bearerAuth("s3cret", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for hdr, want := range map[string]int{"": 401, "Bearer wrong": 401, "s3cret": 401, "Bearer s3cret": 200} {
		r := httptest.NewRequest("POST", "/", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("header %q: got %d want %d", hdr, w.Code, want)
		}
	}
}

// testSSHServer accepts one key and "runs" commands via the local shell.
func testSSHServer(t *testing.T) (addr string, clientKeyFile string, hostKey string) {
	t.Helper()
	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hsigner, _ := ssh.NewSignerFromKey(hpriv)
	cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
	cs, _ := ssh.NewPublicKey(cpub)
	blk, _ := ssh.MarshalPrivateKey(cpriv, "")
	clientKeyFile = filepath.Join(t.TempDir(), "id")
	os.WriteFile(clientKeyFile, pem.EncodeToMemory(blk), 0o600)

	sc := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(cs.Marshal()) {
			return nil, nil
		}
		return nil, os.ErrPermission
	}}
	sc.AddHostKey(hsigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, sc)
		}
	}()
	return ln.Addr().String(), clientKeyFile, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hsigner.PublicKey())))
}

func serveConn(c net.Conn, sc *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, sc)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, _ := nc.Accept()
		go func() {
			for r := range creqs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				cmd := string(r.Payload[4:])
				p := exec.Command("sh", "-c", cmd)
				p.Stdout, p.Stderr = ch, ch.Stderr()
				code := 0
				if err := p.Run(); err != nil {
					code = 1
					if ee, ok := err.(*exec.ExitError); ok {
						code = ee.ExitCode()
					}
				}
				ch.SendRequest("exit-status", false, []byte{0, 0, 0, byte(code)})
				ch.Close()
			}
		}()
	}
}

func testLogin(t *testing.T) *Login {
	addr, key, hk := testSSHServer(t)
	host, port, _ := net.SplitHostPort(addr)
	p, _ := net.LookupPort("tcp", port)
	return &Login{Name: "t", Host: host, Port: p, User: "u", KeyFile: key, HostKey: hk}
}

func TestExec(t *testing.T) {
	l := testLogin(t)
	ctx := context.Background()

	r, err := runSSH(ctx, l, "echo hi; echo oops >&2", 5)
	if err != nil || r.Stdout != "hi\n" || r.Stderr != "oops\n" || r.ExitCode != 0 {
		t.Errorf("success case: %+v %v", r, err)
	}
	r, err = runSSH(ctx, l, "exit 3", 5)
	if err != nil || r.ExitCode != 3 {
		t.Errorf("exit code: %+v %v", r, err)
	}
	start := time.Now()
	if _, err = runSSH(ctx, l, "sleep 10", 1); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("timeout not enforced: %v after %v", err, time.Since(start))
	}
	r, err = runSSH(ctx, l, "head -c 3000000 /dev/zero", 10)
	if err != nil || !r.Truncated || len(r.Stdout) != maxOutput {
		t.Errorf("output cap: truncated=%v len=%d err=%v", r.Truncated, len(r.Stdout), err)
	}
}

func TestWrongHostKeyRejected(t *testing.T) {
	l := testLogin(t)
	_, _, otherHK := testSSHServer(t)
	l.HostKey = otherHK
	if _, err := runSSH(context.Background(), l, "echo hi", 5); err == nil {
		t.Error("connected despite host key mismatch")
	}
}
