package main

import (
	"log"
	"net/http"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	path := "/config/gossh.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	cfg, err := loadConfig(path)
	if err != nil {
		log.Fatal(err)
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "gossh-mcp", Version: "0.1.0"}, nil)
	addTools(server, cfg)

	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	log.Printf("gossh-mcp listening on %s with %d login(s)", cfg.Listen, len(cfg.Logins))
	log.Fatal(http.ListenAndServe(cfg.Listen, bearerAuth(cfg.Secret, handler)))
}
