package main

import (
	"log"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	log.Fatal(run(os.Args[1:]))
}

func run(args []string) error {
	path := "/config/gossh.json"
	if len(args) > 0 {
		path = args[0]
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	log.Printf("gossh-mcp listening on %s with %d login(s)", cfg.Listen, len(cfg.Logins))
	return http.ListenAndServe(cfg.Listen, newHandler(cfg))
}

func newHandler(cfg *Config) http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "gossh-mcp", Version: "0.1.0"}, nil)
	addTools(server, cfg)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	return bearerAuth(cfg.Secret, handler)
}
