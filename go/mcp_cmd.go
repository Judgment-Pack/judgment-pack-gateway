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
	cfg, bindings, err := mcpLoadConfig(config, host.account)
	if err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	if cfg.mcp == nil {
		fmt.Fprintln(stderr, "start: the configuration has no mcp member (docs/design/mcp-server.md)")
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
	// with mcp.signer the front obtains its own token before it serves, and
	// holds its claims to the configuration: a source whose tokens the
	// signer would refuse fails the start, not every call (ADR-0075 §3)
	if err := server.frontStart(ctx); err != nil {
		fmt.Fprintln(stderr, "start:", err)
		return 1
	}
	server.sayDropped(server.table())
	defer server.reports.flush(time.Second)
	if server.front != nil {
		server.reports.controlf("mcp: %s", server.front.startLine())
	}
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

// mcpLoadConfig is gateway mcp's load of the file at path: loadEngineConfig
// with the account lookup mcpAccount chooses.
func mcpLoadConfig(path string, account func(name string) (int, string, error)) (engineConfig, map[string]binding, error) {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return engineConfig{}, nil, fmt.Errorf("engine configuration: %v", err)
	}
	return loadEngineConfigBytesFor(path, data, mcpAccount(account))
}

// mcpAccount chooses gateway mcp's account lookup for a configuration
// parsed: with mcp.signer the front runs in a unit of its own, where the
// platforms' users, whom serve runs sources as, need not exist, and nothing
// in gateway mcp reads the uid or the home a lookup learns, so it looks up
// nothing and refuses nothing (ADR-0075 §5); without mcp.signer, account,
// as before. Serve's lookups are never this.
func mcpAccount(account func(name string) (int, string, error)) func(cfg *engineConfig) func(name string) (int, string, error) {
	return func(cfg *engineConfig) func(name string) (int, string, error) {
		if cfg.mcp != nil && cfg.mcp.signer != nil {
			return noPlatformAccount
		}
		return account
	}
}

// noPlatformAccount is the lookup that answers nothing: no uid, no home.
func noPlatformAccount(string) (int, string, error) { return -1, "", nil }

// frontStart obtains the front's own token before it serves, with
// mcp.signer, and returns its problem, which names the member and not the
// value; without mcp.signer it does nothing.
func (s *mcpServer) frontStart(ctx context.Context) error {
	if s.front == nil {
		return nil
	}
	_, err := s.front.tokens.token(ctx)
	return err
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
