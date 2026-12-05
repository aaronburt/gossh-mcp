package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	defaultTimeout = 60
	maxTimeout     = 600
	maxOutput      = 1 << 20
)

type ExecResult struct {
	Stdout        string  `json:"stdout"`
	Stderr        string  `json:"stderr"`
	ExitCode      int     `json:"exit_code"`
	Truncated     bool    `json:"truncated"`
	TimedOut      bool    `json:"timed_out"`
	QueuedSeconds float64 `json:"queued_seconds"`
}

func hostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{k.Type()}
}

func errUnknownLogin(n string) error { return fmt.Errorf("unknown login %q", n) }

type capBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
	wantPID   bool
	pidDone   bool
	head      []byte
	pid       int
}

func (c *capBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	if c.wantPID && !c.pidDone {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			c.head = append(c.head, p...)
			return n, nil
		}
		c.head = append(c.head, p[:i]...)
		c.pidDone = true
		if pid, err := strconv.Atoi(string(c.head)); err == nil && pid > 0 {
			c.pid = pid
		} else {
			c.buf.Write(c.head)
			c.buf.WriteByte('\n')
		}
		c.head = nil
		p = p[i+1:]
	}
	if room := maxOutput - c.buf.Len(); len(p) > room {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.buf.Write(p)
	return n, nil
}

func (c *capBuffer) snapshot() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := bytes.Clone(c.buf.Bytes())
	if c.wantPID && !c.pidDone {
		b = append(b, c.head...)
	}
	return b, c.truncated
}

func (c *capBuffer) groupID() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pid
}

func trimPartialRune(b []byte) []byte {
	for range utf8.UTFMax {
		if r, size := utf8.DecodeLastRune(b); r == utf8.RuneError && size <= 1 && len(b) > 0 {
			b = b[:len(b)-1]
			continue
		}
		break
	}
	return b
}

const wrapperScript = `if [ -r /proc/$$/stat ]; then read -r _ _ _ _ g _ </proc/$$/stat; else g=$$; fi; echo $g >&2; exec "${SHELL:-sh}" -c "$1"`

func wrapCommand(command string) string {
	return `sh -c '` + wrapperScript + `' sh '` + strings.ReplaceAll(command, `'`, `'\''`) + `'`
}

func killGroup(client *ssh.Client, pid int) {
	sess, err := client.NewSession()
	if err != nil {
		return
	}
	defer sess.Close()
	done := make(chan struct{})
	go func() {
		sess.Run(fmt.Sprintf("kill -s KILL -- -%d", pid))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func runSSH(ctx context.Context, l *Login, command string, timeoutSec int) (ExecResult, error) {
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeout
	}
	timeoutSec = min(timeoutSec, maxTimeout)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	keyBytes, err := os.ReadFile(l.KeyFile)
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: reading key: %w", l.Name, err)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: parsing key: %w", l.Name, err)
	}
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(l.HostKey))
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: parsing host_key: %w", l.Name, err)
	}

	cc := &ssh.ClientConfig{
		User:              l.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: hostKeyAlgorithms(hostKey),
		Timeout:           15 * time.Second,
	}
	addr := net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: connect: %w", l.Name, err)
	}
	defer conn.Close()

	connected := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-connected:
		}
	}()
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cc)
	close(connected)
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: ssh handshake: %w", l.Name, err)
	}
	client := ssh.NewClient(sc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return ExecResult{}, fmt.Errorf("login %q: session: %w", l.Name, err)
	}
	defer sess.Close()

	var stdout capBuffer
	stderr := capBuffer{wantPID: true}
	sess.Stdout, sess.Stderr = &stdout, &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(wrapCommand(command)) }()

	var runErr error
	select {
	case runErr = <-done:
	case <-ctx.Done():
		if pid := stderr.groupID(); pid > 0 {
			killGroup(client, pid)
		}
		client.Close()
		runErr = <-done
	}

	out, outTrunc := stdout.snapshot()
	errOut, errTrunc := stderr.snapshot()
	if outTrunc {
		out = trimPartialRune(out)
	}
	if errTrunc {
		errOut = trimPartialRune(errOut)
	}
	res := ExecResult{
		Stdout:    string(out),
		Stderr:    string(errOut),
		Truncated: outTrunc || errTrunc,
		TimedOut:  errors.Is(ctx.Err(), context.DeadlineExceeded),
	}

	var exitErr *ssh.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	case ctx.Err() != nil:
		res.ExitCode = -1
	default:
		return res, fmt.Errorf("login %q: %w", l.Name, runErr)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return res, fmt.Errorf("login %q: cancelled", l.Name)
	}
	return res, nil
}
