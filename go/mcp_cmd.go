package main

// gateway mcp --config <engine.json> --http | --stdio: the MCP server, run
// from the unprivileged copy of this executable as the frontend's user
// (docs/design/mcp-server.md, "What it is").

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const mcpUsage = "usage: gateway mcp --config <engine.json> (--http | --stdio)"

func cmdMCP(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runMCP(ctx, args, os.Stdin, os.Stdout, os.Stderr, osMCPReachHost())
}

// runMCP is the command with its context, its streams and its view of the
// host given, so a test reads what a refusal says and runs the serving
// paths with a stderr that never drains. A refusal to start is written
// before anything is served, and reads the configuration back to the
// operator who started the process; once serving, everything the process
// says goes through its diagnostics stream, which nothing waits for, and
// what it says as it ends is flushed for at most a second.
func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, reach mcpReachHost) int {
	var config, transport string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 >= len(args) || config != "" {
				fmt.Fprintln(stderr, mcpUsage)
				return 2
			}
			config = args[i+1]
			i++
		case "--http", "--stdio":
			if transport != "" {
				fmt.Fprintln(stderr, mcpUsage)
				return 2
			}
			transport = args[i]
		default:
			fmt.Fprintln(stderr, mcpUsage)
			return 2
		}
	}
	if config == "" || transport == "" {
		fmt.Fprintln(stderr, mcpUsage)
		return 2
	}
	host := osEngineHost()
	cfg, bindings, err := loadEngineConfig(config, host.account)
	if err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	if cfg.mcp == nil {
		fmt.Fprintln(stderr, "start: the configuration has no mcp member (docs/design/mcp-server.md)")
		return 1
	}
	// mcp.signer is read by both units (ADR-0075): until the front's side
	// is built, a front never reads it alone
	if cfg.mcp.signer != nil {
		fmt.Fprintln(stderr, "start: this gateway mcp does not yet reach a signer in another unit; run it with a configuration without mcp.signer")
		return 1
	}
	if transport == "--http" {
		// no unprotected HTTP mode: the resource and an identity are what
		// the transport's authorization is made of
		if cfg.mcp.resource == "" {
			fmt.Fprintln(stderr, "start: --http needs mcp.resource, the URL this server is reached as")
			return 1
		}
		if cfg.identity == nil {
			fmt.Fprintln(stderr, "start: --http needs an identity; there is no unprotected HTTP mode")
			return 1
		}
		if err := validIssuerURL(cfg.identity.issuer); err != nil {
			fmt.Fprintln(stderr, "start: identity.issuer:", err)
			return 1
		}
	}
	if transport == "--stdio" && cfg.mcp.scopeFromCaller {
		fmt.Fprintln(stderr, "start:", errStdioScopeFromCaller)
		return 1
	}
	if err := mcpHoldKeyFile(&cfg, host); err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	identity, err := loadIdentity(cfg.identity)
	if err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	if err := mcpReachCheck(cfg, reach); err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	server, err := newMCPServer(cfg, bindings, identity, config)
	if err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	server.log = stderr
	server.sayDropped(server.table())
	defer server.reports.flush(time.Second)
	server.operatorControls(ctx)
	// from version 53, the file is read again at SIGHUP and when its digest
	// changes, as serve reads its own, and the configuration in force is
	// said (mcp_reread.go)
	// the re-read ends with the transport, and is joined before the
	// diagnostics are flushed
	rereadCtx, endReread := context.WithCancel(ctx)
	reread := newMCPReread(cfg, host.account, reach)
	defer func() { endReread(); reread.wait() }()
	server.installReread(rereadCtx, reread)
	if transport == "--stdio" {
		if err := server.serveStdio(ctx, stdin, stdout, os.Getenv(mcpTokenEnv)); err != nil {
			server.reports.controlf("mcp: %v", err)
			return 1
		}
		return 0
	}
	// the diagnostics stream names no address: a host may forward it
	// anywhere
	server.reports.controlf("mcp: serving --http at the configured address (authority %s, %d tools)", cfg.authority, len(server.table().order))
	if err := server.listenHTTP(ctx); err != nil {
		server.reports.controlf("mcp: the transport ended: %s", transportErrorCategory(err))
		return 1
	}
	return 0
}

// mcpHoldKeyFile holds the caller identity key file the MCP front reads at
// its start to the rule serve's start holds it to, from version 53
// (ADR-0064's amendment, F): its way held as trustedFile holds it, the file
// owned by root or the MCP front's own user and written by its owner alone.
// The MCP front reads the file it was given at start alone and holds no
// seed, so nothing else is held here. A key file serve and the MCP front
// both read, each as its own user, passes both only as root's. The path it
// reads from then on is the resolved one.
func mcpHoldKeyFile(cfg *engineConfig, host engineHost) error {
	if !versionAtLeast(cfg.version, platformRereadVersion) || cfg.identity == nil {
		return nil
	}
	resolved, err := holdKeyFile(cfg.identity.keys, host)
	if err != nil {
		return fmt.Errorf("identity.keys: %v", err)
	}
	cfg.identity.keys = resolved
	cfg.identity.keysHeld, cfg.identity.keysEUID = true, host.euid
	return nil
}
