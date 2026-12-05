package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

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
	_, key, hk := testSSHServer(t)
	ok := fmt.Sprintf(`{"secret":"x","logins":[{"name":"a","host":"h","user":"u","key_file":%q,"host_key":%q}]}`, key, hk)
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

var serverShell = "/bin/bash"

func testSSHServer(t *testing.T) (addr string, clientKeyFile string, hostKey string) {
	t.Helper()
	addr, clientKeyFile, hostKeys := startSSHServer(t)
	return addr, clientKeyFile, hostKeys["ed25519"]
}

func startSSHServer(t *testing.T) (addr string, clientKeyFile string, hostKeys map[string]string) {
	t.Helper()
	_, hpriv, _ := ed25519.GenerateKey(rand.Reader)
	hsigner, _ := ssh.NewSignerFromKey(hpriv)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, _ := ssh.NewSignerFromKey(ecKey)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaSigner, _ := ssh.NewSignerFromKey(rsaKey)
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
	sc.AddHostKey(ecSigner)
	sc.AddHostKey(hsigner)
	sc.AddHostKey(rsaSigner)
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
	authorized := func(k ssh.Signer) string {
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey())))
	}
	return ln.Addr().String(), clientKeyFile, map[string]string{
		"ed25519": authorized(hsigner),
		"ecdsa":   authorized(ecSigner),
		"rsa":     authorized(rsaSigner),
	}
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
				p.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				for _, e := range os.Environ() {
					if !strings.HasPrefix(e, "SHELL=") {
						p.Env = append(p.Env, e)
					}
				}
				if serverShell != "" {
					p.Env = append(p.Env, "SHELL="+serverShell)
				}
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
	r, err = runSSH(ctx, l, "sleep 10", 1)
	if err != nil || !r.TimedOut || time.Since(start) > 5*time.Second {
		t.Errorf("timeout not reported: %+v %v after %v", r, err, time.Since(start))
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

func TestConfigErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.json")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	login := `{"name":"a","host":"h","user":"u","key_file":"k","host_key":"hk"}`
	_, goodKey, _ := testSSHServer(t)
	negative := write(`{"secret":"x","max_concurrent":-1,"logins":[` + login + `]}`)
	badKey := filepath.Join(dir, "bad")
	os.WriteFile(badKey, []byte("not a key"), 0o600)
	cases := map[string]string{
		"missing file":  filepath.Join(dir, "none.json"),
		"bad json":      write(`{`),
		"no logins":     write(`{"secret":"x","logins":[]}`),
		"duplicate":     write(`{"secret":"x","logins":[` + login + `,` + login + `]}`),
		"no name":       write(`{"secret":"x","logins":[{"host":"h"}]}`),
		"negative cap":  negative,
		"unknown field": write(`{"secret":"x","typo":1,"logins":[` + login + `]}`),
		"missing key":   write(`{"secret":"x","logins":[` + login + `]}`),
		"bad port":      write(`{"secret":"x","logins":[{"name":"a","port":70000,"host":"h","user":"u","key_file":"k","host_key":"hk"}]}`),
		"bad key file":  write(fmt.Sprintf(`{"secret":"x","logins":[{"name":"a","host":"h","user":"u","key_file":%q,"host_key":"hk"}]}`, badKey)),
		"bad host key":  write(fmt.Sprintf(`{"secret":"x","logins":[{"name":"a","host":"h","user":"u","key_file":%q,"host_key":"garbage"}]}`, goodKey)),
	}
	for name, path := range cases {
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, ok := (&Config{Logins: []Login{{Name: "a"}}}).login("b"); ok {
		t.Error("found nonexistent login")
	}
}

func TestSSHSetupErrors(t *testing.T) {
	good := testLogin(t)
	ctx := context.Background()
	mutate := map[string]func(l *Login){
		"missing key file": func(l *Login) { l.KeyFile = filepath.Join(t.TempDir(), "none") },
		"bad key": func(l *Login) {
			p := filepath.Join(t.TempDir(), "bad")
			os.WriteFile(p, []byte("not a key"), 0o600)
			l.KeyFile = p
		},
		"bad host key": func(l *Login) { l.HostKey = "garbage" },
		"unreachable":  func(l *Login) { l.Port = 1 },
		"auth rejected": func(l *Login) {
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			blk, _ := ssh.MarshalPrivateKey(priv, "")
			p := filepath.Join(t.TempDir(), "other")
			os.WriteFile(p, pem.EncodeToMemory(blk), 0o600)
			l.KeyFile = p
		},
	}
	for name, m := range mutate {
		l := *good
		m(&l)
		if _, err := runSSH(ctx, &l, "echo hi", 5); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestRun(t *testing.T) {
	if err := run([]string{filepath.Join(t.TempDir(), "none.json")}); err == nil {
		t.Error("expected error for missing config")
	}
	p := filepath.Join(t.TempDir(), "c.json")
	_, key, hk := testSSHServer(t)
	os.WriteFile(p, []byte(fmt.Sprintf(`{"listen":"256.0.0.1:1","secret":"x","logins":[{"name":"a","host":"h","user":"u","key_file":%q,"host_key":%q}]}`, key, hk)), 0o600)
	if err := run([]string{p}); err == nil {
		t.Error("expected listen error")
	}
}

func TestPinnedHostKeyTypes(t *testing.T) {
	addr, key, hostKeys := startSSHServer(t)
	host, port, _ := net.SplitHostPort(addr)
	p, _ := net.LookupPort("tcp", port)
	for kind, hk := range hostKeys {
		l := &Login{Name: "t", Host: host, Port: p, User: "u", KeyFile: key, HostKey: hk}
		r, err := runSSH(context.Background(), l, "echo hi", 5)
		if err != nil || r.Stdout != "hi\n" {
			t.Errorf("%s host key: %+v %v", kind, r, err)
		}
	}
}

func processAlive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	end := bytes.LastIndexByte(b, ')')
	return end >= 0 && end+2 < len(b) && b[end+2] != 'Z'
}

func processGone(pid int) bool {
	for range 30 {
		if !processAlive(pid) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func readPID(t *testing.T, path string) int {
	t.Helper()
	for range 30 {
		if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(b)) != "" {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return pid
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("pid file never written")
	return 0
}

func TestTimeoutWithBackgroundChildReportsTimeout(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, "sleep 10 & echo bg_open", 1)
	if err != nil || !r.TimedOut || r.Stdout != "bg_open\n" {
		t.Errorf("got %+v %v", r, err)
	}
}

func TestTimeoutKeepsPartialOutput(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, "echo partial_out; echo partial_err >&2; sleep 20", 1)
	if err != nil || !r.TimedOut || r.Stdout != "partial_out\n" || r.Stderr != "partial_err\n" {
		t.Errorf("got %+v %v", r, err)
	}
}

func TestTimeoutKillsRemoteProcesses(t *testing.T) {
	l := testLogin(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := "sleep 30 & echo $! > " + pidFile + "; wait"
	if r, err := runSSH(context.Background(), l, cmd, 1); err != nil || !r.TimedOut {
		t.Fatalf("got %+v %v", r, err)
	}
	if pid := readPID(t, pidFile); !processGone(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Errorf("remote process %d survived the timeout", pid)
	}
}

func TestOutputCapKeepsRunesWhole(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, "yes € | tr -d '\\n' | head -c 1100000", 20)
	if err != nil || !r.Truncated || !utf8.ValidString(r.Stdout) || strings.ContainsRune(r.Stdout, utf8.RuneError) {
		t.Errorf("truncated=%v valid=%v len=%d err=%v", r.Truncated, utf8.ValidString(r.Stdout), len(r.Stdout), err)
	}
	if len(r.Stdout) > maxOutput || len(r.Stdout) < maxOutput-utf8.UTFMax {
		t.Errorf("unexpected length %d", len(r.Stdout))
	}
}

func TestCommandQuotingSurvivesWrapper(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, `printf '%s|' "it's" 'a"b' $((1+1)); echo $0 >/dev/null`, 5)
	if err != nil || r.Stdout != "it's|a\"b|2|" || r.Stderr != "" {
		t.Errorf("got %+v %v", r, err)
	}
}

func TestRunsUnderLoginShell(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, `[[ 1 == 1 ]] && echo ok; echo ${BASH_VERSION:+bash}`, 5)
	if err != nil || r.Stdout != "ok\nbash\n" || r.Stderr != "" {
		t.Errorf("login shell not used: %+v %v", r, err)
	}

	serverShell = ""
	defer func() { serverShell = "/bin/bash" }()
	r, err = runSSH(context.Background(), l, `echo ${BASH_VERSION:-none}`, 5)
	if err != nil || r.Stdout != "none\n" {
		t.Errorf("fallback to sh failed: %+v %v", r, err)
	}
}

func TestStderrCapIgnoresWrapperLine(t *testing.T) {
	l := testLogin(t)
	r, err := runSSH(context.Background(), l, "head -c 1048576 /dev/zero | tr '\\0' x >&2", 20)
	if err != nil || r.Truncated || len(r.Stderr) != maxOutput {
		t.Errorf("exact cap: truncated=%v len=%d err=%v", r.Truncated, len(r.Stderr), err)
	}
	r, err = runSSH(context.Background(), l, "head -c 1048577 /dev/zero | tr '\\0' x >&2", 20)
	if err != nil || !r.Truncated || len(r.Stderr) != maxOutput {
		t.Errorf("over cap: truncated=%v len=%d err=%v", r.Truncated, len(r.Stderr), err)
	}
}

func TestCapBufferKeepsNonPIDFirstLine(t *testing.T) {
	c := capBuffer{wantPID: true}
	c.Write([]byte("sh: boom\nmore\n"))
	out, _ := c.snapshot()
	if string(out) != "sh: boom\nmore\n" || c.groupID() != 0 {
		t.Errorf("got %q pid=%d", out, c.groupID())
	}
	d := capBuffer{wantPID: true}
	d.Write([]byte("12"))
	d.Write([]byte("34\nhi"))
	if out, _ := d.snapshot(); string(out) != "hi" || d.groupID() != 1234 {
		t.Errorf("got %q pid=%d", out, d.groupID())
	}
}
