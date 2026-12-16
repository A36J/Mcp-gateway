// Command gateway runs the gateway: the upstream HTTP server with the
// gateway's enterprise layer added through upstream's extension points.
//
// Derived from upstream transports/bifrost-http/main.go (Apache-2.0) and
// modified by the gateway project: own flag/env names and banner; the
// enterprise layer is wired in here.
//
// After upstream's Bootstrap it installs the gateway's enterprise layer
// (identity and auth so far; RBAC/DAC, access profiles, audit and
// guardrails follow phase by phase; see GATEWAY_FORK.md).
package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	_ "time/tzdata" // calendar log periods need IANA zones; container images may ship none

	_ "go.uber.org/automaxprocs" // set GOMAXPROCS from container cgroup limits

	"github.com/A36J/Mcp-gateway/gateway/internal/brand"
	"github.com/A36J/Mcp-gateway/gateway/internal/gwauth"
	core "github.com/maximhq/bifrost/core"
	schemas "github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/profiling"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
)

// uiContent is the built dashboard. scripts/build.sh fills ./ui; a plain
// `go build` without it serves only the placeholder file kept in git.
//
//go:embed all:ui
var uiContent embed.FS

// Version is set at build time with -ldflags "-X main.Version=...".
var Version string

var logger = core.NewDefaultLogger(schemas.LogLevelInfo)

// envFirst returns the first non-empty environment variable among names.
// The gateway reads its own GATEWAY_* names first and falls back to the
// upstream names, which existing deployments already set.
func envFirst(names ...string) string {
	for _, name := range names {
		if v := os.Getenv(name); v != "" {
			return v
		}
	}
	return ""
}

func main() {
	if Version == "" {
		Version = "v1.0.0" // same default as upstream's entry point
	}

	server := upstream.NewBifrostHTTPServer(Version, uiContent)

	defaultHost := envFirst("GATEWAY_HOST", "BIFROST_HOST")
	if defaultHost == "" {
		defaultHost = upstream.DefaultHost
	}
	defaultLogLevel := strings.ToLower(os.Getenv("LOG_LEVEL"))
	if defaultLogLevel == "" {
		defaultLogLevel = upstream.DefaultLogLevel
	}

	flag.StringVar(&server.Port, "port", upstream.DefaultPort, "Port to run the server on")
	flag.StringVar(&server.Host, "host", defaultHost, "Host to bind to (default: localhost; override with GATEWAY_HOST)")
	flag.StringVar(&server.AppDir, "app-dir", upstream.DefaultAppDir, "Application data directory (contains config.json and logs)")
	flag.StringVar(&server.BasePath, "base-path", envFirst("GATEWAY_BASE_PATH", "BIFROST_BASE_PATH"), "URL path prefix when served behind a reverse proxy, e.g. /gateway")
	flag.StringVar(&server.LogLevel, "log-level", defaultLogLevel, "Log level: debug, info, warn, error")
	flag.StringVar(&server.LogOutputStyle, "log-style", upstream.DefaultLogOutputStyle, "Log output: json or pretty")
	flag.Parse()

	fmt.Printf("\n  Gateway %s\n\n", Version)

	pprofServer := profiling.Start()

	logger.SetOutputType(schemas.LoggerOutputType(server.LogOutputStyle))
	logger.SetLevel(schemas.LogLevel(server.LogLevel))
	lib.SetLogger(logger)
	upstream.SetLogger(logger)
	handlers.SetLogger(logger)

	// The dashboard's page shell carries the gateway's name and marks; it must
	// be set before Bootstrap, which registers the UI routes with it.
	server.ShellRewriter = brand.RewriteShell
	// Hooks upstream copies during Bootstrap (store callbacks, resolvers).
	gwauth.Prepare(server)

	ctx := context.Background()
	started := time.Now()
	if err := server.Bootstrap(ctx); err != nil {
		logger.Error("failed to bootstrap server: %v", err)
		os.Exit(1)
	}
	logger.Info("bootstrap took %d ms", time.Since(started).Milliseconds())

	// The gateway's enterprise layer: identity and the auth layer in front of
	// the upstream router (notes/research/08-auth-integration.md).
	auth, err := gwauth.Install(ctx, server, logger)
	if err != nil {
		logger.Error("failed to install the gateway auth layer: %v", err)
		os.Exit(1)
	}
	for route, fn := range brand.Routes(server.BasePath) {
		auth.AddPublicRoute(route, fn)
	}

	// Start blocks until SIGINT/SIGTERM triggers a graceful shutdown.
	if err := server.Start(); err != nil {
		logger.Error("failed to start server: %v", err)
		os.Exit(1)
	}
	if pprofServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := pprofServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("pprof server shutdown error: %v", err)
		}
	}
	logger.Info("server stopped")
}
