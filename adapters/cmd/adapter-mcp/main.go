// Command adapter-mcp is the gateway's MCP-shaped adapter, spawned by
// `gateway serve` as a source declared with `--source-shape NAME=mcp`
// (SPEC.md §6). It reads the canonical arguments on stdin -- which tool,
// with what arguments -- calls that tool on the configured server, over
// stdio or, for a remote server given by --url, over Streamable HTTP, and
// writes one envelope on stdout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"adapters/mcp"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// headerList is a flag given once per header.
type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ",") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	customer := fs.Bool("customer-binding", false, "require owner-declared tools and descriptor approval; sandbox a local server command")
	sandboxPolicy := fs.String("sandbox-policy", "", "separate operator sandbox policy file; workspace-write by default")
	sandboxSource := fs.String("sandbox-source", "", "source identity for a sandbox policy override")
	sandboxWorkspace := fs.String("sandbox-workspace", "", "absolute workspace directory for a customer command")
	sandboxEnclosing := fs.Bool("sandbox-enclosing", false, "operator assertion that an enclosing launcher already confines this customer command; no independent enforcement claim")
	image := fs.String("image", "", "pinned server image, name[:tag]@sha256:<64 hex>; or give a local server command after --, or a remote server's --url")
	url := fs.String("url", "", "a remote server reached over Streamable HTTP, used as written: https, or http at a loopback address written as one; no user, no query, no fragment")
	bearer := fs.String("bearer", "", "with --url, the member of the --credentials file sent as Authorization: Bearer")
	var passthroughHeaders, passthroughSession headerList
	fs.Var(&passthroughSession, "passthrough-session-header", "with --url: as --passthrough-header, its value sent on every request of the call's own upstream session (ADR-0070); never DPoP")
	fs.Var(&passthroughHeaders, "passthrough-header", "with --url: an upstream name a call's passthrough value, from the passthroughHeaders member of the request on stdin, is sent under on the tools/call request (ADR-0070); at most twice; never a value on the command line")
	identityAudience := fs.String("identity-token-audience", "", "with --url, in place of --bearer: the audience of an identity token asked of the platform's metadata server at its fixed address, sent as Authorization: Bearer; the --credentials file holds sealKey alone (ADR-0067)")
	tokenOnly := fs.Bool("token-only", false, "with --identity-token-audience: obtain the identity token and write it on stdout sealed under the credentials file's sealKey, instead of reading a request; a call is then handed it in "+mcp.SealedTokenVariable)
	var headers headerList
	fs.Var(&headers, "header", "with --url, NAME=VALUE sent on every request as written; may be given more than once; a credential's header and the protocol's are refused")
	caFile := fs.String("ca-file", "", "with --url, a PEM file whose certificates are the only roots trusted for the server, instead of the system's")
	credentials := fs.String("credentials", "", "path of a JSON object of strings that become the server's environment; with --url, the object whose --bearer member is sent")
	runtime := fs.String("runtime", "docker", "container runtime command for --image: docker or podman")
	endpoint := fs.String("endpoint", "", "the host the server reaches, as the operator names it; recorded as the receipt's endpoint")
	tools := fs.String("tools", "", "the only tools a request may name, comma-separated; all offered when empty")
	errorResults := fs.Bool("error-results", false, "envelope a tool result that reports an error as the result of the call instead of failing: what an executor needs, since a target's refusal of a write is a response to receipt")
	maxOutput := fs.Int64("max-output", 1<<20, "bound on the envelope in bytes; keep it at or below the gateway's --source-max-output")
	timeout := fs.Duration("timeout", 20*time.Second, "time allowed for the call; the adapter's cleanup wait budget for stopping the server is nine seconds on top of it for an --image server, seven for a server command given after --, five for ending a --url server's session. The gateway's source timeout (thirty seconds by default, or the --source-timeout given that source) starts before the adapter does, so keep this plus that budget under it, with further margin for that start and for the adapter's report: the margin is what a call reaching this deadline needs to be reported rather than killed")
	check := fs.Bool("check", false, "start the server, complete the handshake and list its tools, then report on stdout instead of reading a request and calling; nothing is minted from the report")
	probe := fs.String("probe", "", "with --check, a tool to call once with no arguments, so a server that lists its tools without reaching its platform is found out; its result is read for an error and discarded")
	probeFailure := fs.String("probe-failure", "", "with --probe, text the probe's answer begins with when the platform was not reached, for a server that answers its own failure as ordinary text")
	var ownerChunks headerList
	fs.Var(&ownerChunks, "tool-taxonomies", "versioned canonical base64url owner declaration chunks, at most16KiB each")
	ownerFile := fs.String("owner-declaration-file", "", "immutable canonical version1 owner declaration file; exclusive with --tool-taxonomies")
	ownerPin := fs.String("owner-declaration-pin", "", "exact digest of the owner declaration bytes")
	snapshotFile := fs.String("descriptor-snapshot", "", "immutable approved V2 snapshot file")
	snapshotPin := fs.String("descriptor-pin", "", "exact approved snapshot digest")
	approvedOperation := fs.String("approved-operation", "", "exact approved source operation")
	descriptorsOperation := fs.String("descriptors-operation", "", "exact captured source operation")
	approvedPlatform := fs.String("approved-platform", "", "approved platform identity")
	approvedBinding := fs.String("approved-binding", "", "approved pinned binding identity")
	descriptorsPlatform := fs.String("descriptors-platform", "", "with --check and --descriptors-binding, capture the allowed tools' descriptions and input schemas, and the server's identity, into the report's snapshot for this platform (docs/design/tool-descriptors.md)")
	descriptorsBinding := fs.String("descriptors-binding", "", "with --descriptors-platform, the pinned binding the snapshot is captured for, name@sha256:<64 hex>")
	// The gateway splits a source command on whitespace and parses no
	// quotes, so what comes after "--" is given word by word: a server
	// command with its arguments, or, with --image, the server's own
	// arguments inside the container. Nothing else is positional, and the
	// line is split at its first "--" before the flags are parsed: parsed
	// together, a "--" could be consumed as a flag's value, and without
	// one Go's flag parsing would stop at the first word and hand every
	// later flag to the server, silently.
	flags, positional := splitAtDelimiter(args)
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "adapter-mcp: a server command or a server's arguments follow --; nothing else is positional")
		return 2
	}
	if *image == "" && *url == "" && len(positional) == 0 {
		fmt.Fprintln(stderr, "usage: adapter-mcp (--image REF@sha256:HEX [-- SERVER ARGS...] | --url https://HOST/PATH [--bearer MEMBER | --identity-token-audience AUDIENCE [--token-only]] [--header NAME=VALUE]... [--passthrough-header NAME] [--ca-file PEM] | [options] -- CMD ARGS...) [--check] [--credentials FILE] [--runtime docker|podman] [--endpoint HOST] [--tools A,B] [--max-output BYTES] [--timeout D]")
		return 2
	}
	cfg := mcp.Config{Runtime: *runtime, Image: *image, URL: *url, Bearer: *bearer, IdentityAudience: *identityAudience, Headers: headers, CAFile: *caFile, Credentials: *credentials, Endpoint: *endpoint, MaxOutput: *maxOutput}
	cfg.Customer = *customer
	cfg.PassthroughHeaders = []string(passthroughHeaders)
	cfg.PassthroughSession = []string(passthroughSession)
	cfg.SandboxPolicy, cfg.SandboxSource, cfg.SandboxWorkspace = *sandboxPolicy, *sandboxSource, *sandboxWorkspace
	cfg.SandboxEnclosing = *sandboxEnclosing
	if !*customer && (*sandboxPolicy != "" || *sandboxSource != "" || *sandboxWorkspace != "") {
		fmt.Fprintln(stderr, "sandbox-policy-invalid: sandbox flags require --customer-binding")
		return 2
	}
	if *image != "" {
		cfg.Args = positional
	} else {
		cfg.Command = positional
	}
	cfg.ErrorResults = *errorResults
	var ownerErr error
	cfg.ToolTaxonomies, ownerErr = mcp.DecodeOwnerTaxonomies(ownerChunks)
	if ownerErr != nil {
		fmt.Fprintln(stderr, "adapter-mcp:", ownerErr)
		return 2
	}
	cfg.OwnerDeclarationFile, cfg.OwnerDeclarationPin = *ownerFile, *ownerPin
	cfg.DescriptorSnapshot, cfg.DescriptorPin = *snapshotFile, *snapshotPin
	cfg.ApprovedPlatform, cfg.ApprovedBinding = *approvedPlatform, *approvedBinding
	cfg.ApprovedOperation = *approvedOperation
	if *tools != "" {
		cfg.Tools = strings.Split(*tools, ",")
	}
	if (*probe != "" && !*check) || (*probeFailure != "" && *probe == "") {
		fmt.Fprintln(stderr, "adapter-mcp: --probe is for --check, and --probe-failure for --probe")
		return 2
	}
	cfg.Probe, cfg.ProbeFailure = *probe, *probeFailure
	if (*descriptorsPlatform != "") != (*descriptorsBinding != "") || (*descriptorsPlatform != "" && !*check) {
		fmt.Fprintln(stderr, "adapter-mcp: --descriptors-platform and --descriptors-binding go together, and with --check")
		return 2
	}
	if *descriptorsOperation != "" && *descriptorsPlatform == "" {
		fmt.Fprintln(stderr, "adapter-mcp: --descriptors-operation requires a capture target")
		return 2
	}
	if *descriptorsPlatform != "" {
		cfg.Descriptors = &mcp.DescriptorTarget{Platform: *descriptorsPlatform, Binding: *descriptorsBinding, Operation: *descriptorsOperation}
	}
	// The form is held before anything is read -- the request, the
	// credentials -- so a configuration naming two servers, or a remote
	// one off its rules, is refused with stdin untouched.
	if err := cfg.Refusal(); err != nil {
		fmt.Fprintln(stderr, "adapter-mcp:", err)
		if *check {
			stdout.Write(mcp.FailedCheck(err.Error()))
		}
		return 1
	}
	if *tokenOnly && (*check || *identityAudience == "") {
		fmt.Fprintln(stderr, "adapter-mcp: --token-only is for --identity-token-audience, and a run apart from --check")
		return 2
	}
	// A sealed token is for a call; a check and the token step alone ask
	// the metadata server themselves.
	if *identityAudience != "" && !*check && !*tokenOnly {
		cfg.SealedToken = os.Getenv(mcp.SealedTokenVariable)
	}
	// An identity token step's failure exits with the token step's status,
	// which the gateway tells "no credential" and "seal unusable" by.
	failed := func(err error) int {
		var identity *mcp.IdentityFailure
		if errors.As(err, &identity) {
			return identity.Status
		}
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var out []byte
	if *tokenOnly {
		sealed, err := mcp.ObtainSealed(ctx, cfg)
		if err != nil {
			fmt.Fprintln(stderr, "adapter-mcp: token step:", err)
			return failed(err)
		}
		out = sealed
	} else if *check {
		// No request is read: the check is the operator's, not an
		// acquisition, and stdin is whatever they left attached.
		report, err := mcp.Check(ctx, cfg)
		if err != nil {
			// The reason goes to stdout as a report of the same shape,
			// for the caller that reads reports, and to stderr for the
			// operator; the exit status says the platform did not answer.
			fmt.Fprintln(stderr, "adapter-mcp: check:", err)
			stdout.Write(mcp.FailedCheck(err.Error()))
			return 1
		}
		out = report
	} else {
		req, err := mcp.ParseRequest(stdin)
		if err != nil {
			fmt.Fprintln(stderr, "adapter-mcp:", err)
			return 1
		}
		// A call's passthrough value, from the request alone (ADR-0070): a
		// request carrying one for a binding that names no header is
		// refused, its value quoted nowhere.
		if len(req.Passthrough) > 0 {
			if len(cfg.PassthroughHeaders)+len(cfg.PassthroughSession) == 0 {
				fmt.Fprintln(stderr, "adapter-mcp: request: passthroughHeaders is given and --passthrough-header names no header to send them under")
				return 1
			}
			cfg.PassthroughValues = req.Passthrough
		}
		if cfg.CallMeta, err = mcp.TakeCallMeta(os.LookupEnv, os.Unsetenv); err != nil {
			fmt.Fprintln(stderr, "adapter-mcp:", err)
			return 1
		}
		envelope, err := mcp.Acquire(ctx, cfg, req)
		if err != nil {
			fmt.Fprintln(stderr, "adapter-mcp:", err)
			// A DPoP nonce challenge's nonce goes on stdout beside its
			// status, whole, for the gateway to hand the caller.
			var nonce *mcp.DPoPNonceRequired
			if errors.As(err, &nonce) {
				stdout.Write(nonce.Report())
				return mcp.DPoPNonceStatus
			}
			return failed(err)
		}
		out = envelope
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, "adapter-mcp: write stdout:", err)
		return 1
	}
	return 0
}

// splitAtDelimiter divides the command line at its first "--": the
// adapter's flags before it, the server's words after it.
func splitAtDelimiter(args []string) (flags, positional []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}
