package main

import (
	"context"
	"log"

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
		Description: "Run a shell command on a login over SSH. Returns stdout, stderr and the exit code.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, ExecResult, error) {
		l, ok := cfg.login(in.Login)
		if !ok {
			return nil, ExecResult{}, errUnknownLogin(in.Login)
		}
		res, err := runSSH(ctx, l, in.Command, in.TimeoutSeconds)
		log.Printf("exec login=%s exit=%d err=%v cmd=%q", l.Name, res.ExitCode, err, in.Command)
		return nil, res, err
	})
}
