package main

import (
	"context"
	"log"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type loginInfo struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type listOut struct {
	Logins []loginInfo `json:"logins"`
}

type execIn struct {
	Login          string `json:"login" jsonschema:"name of the login, from list_logins"`
	Command        string `json:"command" jsonschema:"shell command to run on the remote host"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"optional timeout, default 60, max 600"`
}

func addTools(s *mcp.Server, cfg *Config) {
	slots := make(chan struct{}, max(cfg.MaxConcurrent, 1))
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_logins",
		Description: "List the SSH logins available to run commands on.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listOut, error) {
		out := listOut{Logins: []loginInfo{}}
		for _, l := range cfg.Logins {
			out.Logins = append(out.Logins, loginInfo{l.Name, l.Description})
		}
		return nil, out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "exec",
		Description: "Run a shell command on a login over SSH, using that user's login shell. Returns stdout, stderr and exit_code. If the command runs past its timeout, the result has timed_out: true (it is not reported as an error), with whatever output it produced, so always check timed_out. Output over 1 MiB per stream is cut and truncated is true.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, ExecResult, error) {
		l, ok := cfg.login(in.Login)
		if !ok {
			return nil, ExecResult{}, errUnknownLogin(in.Login)
		}
		log.Printf("exec start login=%s cmd=%q", l.Name, in.Command)
		queuedAt := time.Now()
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ExecResult{}, ctx.Err()
		}
		defer func() { <-slots }()
		queued := time.Since(queuedAt)
		start := time.Now()
		res, err := runSSH(ctx, l, in.Command, in.TimeoutSeconds)
		res.QueuedSeconds = queued.Seconds()
		log.Printf("exec done login=%s exit=%d err=%v queued=%s took=%s cmd=%q", l.Name, res.ExitCode, err, queued.Round(time.Millisecond), time.Since(start).Round(time.Millisecond), in.Command)
		return nil, res, err
	})
}
