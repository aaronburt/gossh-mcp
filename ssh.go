package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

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
	buf       bytes.Buffer
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := maxOutput - c.buf.Len(); n > room {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.buf.Write(p)
	return n, nil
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
	go func() { <-ctx.Done(); conn.Close() }()

	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cc)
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

	var stdout, stderr capBuffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	runErr := sess.Run(command)

	res := ExecResult{Stdout: stdout.buf.String(), Stderr: stderr.buf.String(), Truncated: stdout.truncated || stderr.truncated}
	var exitErr *ssh.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	case ctx.Err() != nil:
		return res, fmt.Errorf("login %q: command timed out after %ds", l.Name, timeoutSec)
	default:
		return res, fmt.Errorf("login %q: %w", l.Name, runErr)
	}
	return res, nil
}
