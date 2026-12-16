package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// connectRequest is what the operator asked `connect` to write: a platform
// entry, in the terms the configuration file uses.
type connectRequest struct {
	config      string
	platform    string
	binding     string            // a catalog name; the pin is computed here
	credentials map[string]string // by operation: the path as written; never a value
	user        string
	endpoint    string
	environment []string // KEY=VALUE
	// parameters fill the binding's placeholders (--parameter NAME=VALUE,
	// engineVersion 8); none given on --replace keeps the entry's own.
	parameters []string
	write      bool
	replace    bool
	// noDescriptors has the live check capture nothing, for a deployment
	// whose descriptors are confidential beyond what screening finds
	// (docs/design/tool-descriptors.md): the entry is written without a pin.
	noDescriptors bool
	// preview names a platform whose served descriptors are rendered and
	// nothing written (--preview-descriptors).
	preview          string
	previewOperation string
	// afterWrite is run once the configuration is in place, under the
	// lock connect holds (the publisher record, publisher.go); nil for
	// none. Its error is connect's, the configuration written.
	afterWrite func(*configFile) error
	// repinned names the other platforms on the binding replaced, which
	// --replace re-pins to the same file in the same write; set by connect.
	repinned []string
}

// connectOutcome is what connect has to say: the statements the
// configuration was accepted under (a root signer, a host runtime socket),
// what each platform operation answered, and the file written.
type connectOutcome struct {
	statements []string
	answers    []string
	written    string
	// after is what to do once the file is written: which processes must
	// restart for it to be served.
	after []string
}

const (
	// checkTimeout is the time an adapter's check is given: an image the
	// runtime does not hold yet is pulled first, which the twenty seconds
	// an adapter gives an acquisition by default may not cover, nor the
	// thirty after which the gateway cancels a source. The adapter is given
	// these five minutes as its timeout, and this process allows checkGrace
	// more for it to stop what it ran.
	checkTimeout = 5 * time.Minute
	checkGrace   = 30 * time.Second
	// checkMaxOutput bounds an adapter's report: a report is a few lines.
	checkMaxOutput = 1 << 20
)

const connectUsage = "usage: gateway connect --config <engine.json> <platform> --binding <name> --credentials-file <operation>=<path>... --user <name> [--endpoint HOST] [--environment KEY=VALUE]... [--parameter NAME=VALUE]... [--write] [--replace] [--no-descriptors]\n       gateway connect --config <engine.json> --preview-descriptors <platform>"

// cmdConnect writes a platform entry into the engine's configuration:
// after holding the configuration it would produce to every refusal
// `serve` applies -- the paths it makes and the users it switches to
// included -- and after each of the platform's adapters, run once in
// check mode as the platform's user, has reported that the platform
// answered. Nothing is acquired and no receipt is minted; a platform that
// cannot be reached is not silently configured.
func cmdConnect(args []string) int {
	req, msg, ok := parseConnectArgs(args)
	if !ok {
		fmt.Fprintln(os.Stderr, msg)
		return 2
	}
	if req.preview != "" {
		cfg, bindings, err := loadEngineConfig(req.config, osEngineHost().account)
		if err != nil {
			fmt.Fprintln(os.Stderr, "connect:", printable(err.Error()))
			return 1
		}
		preview, err := previewDescriptors(req.config, cfg, bindings, req.preview, req.previewOperation)
		if err != nil {
			fmt.Fprintln(os.Stderr, "connect:", printable(err.Error()))
			return 1
		}
		fmt.Fprint(os.Stdout, preview)
		return 0
	}
	closeInheritedDescriptors()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	outcome, err := connectPublisher(ctx, req, osEngineHost(), runCheck, defaultPublisherChecker())
	return printOutcome(os.Stdout, os.Stderr, req.platform, outcome, err)
}

// printOutcome writes what a connect produced -- each statement and each
// answer as one line whatever the platform answered (printable), then the
// error or what was written -- and returns the exit status.
func printOutcome(stdout, stderr io.Writer, platform string, out connectOutcome, err error) int {
	for _, statement := range out.statements {
		fmt.Fprintln(stderr, "connect:", printable(statement))
	}
	for _, answer := range out.answers {
		fmt.Fprintln(stdout, printable(answer))
	}
	if err != nil {
		fmt.Fprintln(stderr, "connect:", printable(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "%s: written to %s\n", printable(platform), printable(out.written))
	for _, line := range out.after {
		fmt.Fprintln(stdout, printable(line))
	}
	return 0
}

// printable is text for one line of a terminal: every character that is
// not graphic -- a newline, a carriage return, the escape that starts a
// terminal control sequence, an invalid byte -- is written in its escaped
// form, so what a platform or an adapter answered cannot end the line,
// forge another, or move the cursor. A backslash is left as it is: it
// forges nothing, and a Windows path is made of them. Applied after
// redaction, at the point of printing, and nowhere else.
func printable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsGraphic(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += size
	}
	return b.String()
}

// parseConnectArgs reads the command line; the platform is the one
// positional argument, wherever it stands among the flags.
func parseConnectArgs(args []string) (connectRequest, string, bool) {
	req := connectRequest{credentials: map[string]string{}}
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&req.config, "config", "", "")
	fs.StringVar(&req.binding, "binding", "", "")
	var credentialsErr error
	fs.Func("credentials-file", "", func(s string) error {
		op, path, ok := strings.Cut(s, "=")
		if !ok || op == "" || path == "" {
			credentialsErr = fmt.Errorf("--credentials-file expects <operation>=<path>, not %q", s)
			return nil
		}
		if _, twice := req.credentials[op]; twice {
			credentialsErr = fmt.Errorf("--credentials-file names %s twice", op)
			return nil
		}
		req.credentials[op] = path
		return nil
	})
	fs.StringVar(&req.user, "user", "", "")
	fs.StringVar(&req.endpoint, "endpoint", "", "")
	fs.Func("environment", "", func(s string) error { req.environment = append(req.environment, s); return nil })
	fs.Func("parameter", "", func(s string) error { req.parameters = append(req.parameters, s); return nil })
	fs.BoolVar(&req.write, "write", false, "")
	fs.BoolVar(&req.replace, "replace", false, "")
	fs.BoolVar(&req.noDescriptors, "no-descriptors", false, "")
	fs.StringVar(&req.preview, "preview-descriptors", "", "")
	fs.StringVar(&req.previewOperation, "operation", "", "")
	// Go's flag parsing stops at the first word that is not a flag; the
	// platform may stand there, and parsing resumes after it.
	for {
		if err := fs.Parse(args); err != nil {
			return req, connectUsage + "\n" + err.Error(), false
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if req.platform != "" {
			return req, connectUsage + "\n" + fmt.Sprintf("one platform, not %q and %q", req.platform, rest[0]), false
		}
		req.platform, args = rest[0], rest[1:]
	}
	if credentialsErr != nil {
		return req, connectUsage + "\n" + credentialsErr.Error(), false
	}
	// A preview reads the configuration and names the platform with the
	// flag; it takes nothing that would be written.
	if req.preview != "" {
		if req.config == "" || req.platform != "" || req.binding != "" || len(req.credentials) > 0 || req.user != "" || req.replace || req.write || req.noDescriptors || len(req.parameters) > 0 {
			return req, connectUsage, false
		}
		return req, "", true
	}
	if req.previewOperation != "" {
		return req, connectUsage, false
	}
	if req.platform == "" || req.config == "" || req.binding == "" || len(req.credentials) == 0 || req.user == "" {
		return req, connectUsage, false
	}
	return req, "", true
}

// connect is the command without the process around it. check runs one
// derived source's adapter in check mode and returns its report; the
// caller decides as whom.
func connect(ctx context.Context, req connectRequest, host engineHost, check func(context.Context, sourceSpec) ([]byte, error)) (connectOutcome, error) {
	var out connectOutcome
	if err := validPlatformName(req.platform); err != nil {
		return out, err
	}
	// The file's directory is held open from here to the rename, so what
	// is read, written beside it and put in place is in that directory
	// whatever a path component is swapped for meanwhile; the file must
	// be one this command can put in place, judged before any adapter is
	// run for nothing; and one connect at a time holds the file.
	file, err := openConfigFile(req.config)
	if err != nil {
		return out, err
	}
	defer file.close()
	data, err := file.read()
	if err != nil {
		return out, err
	}
	cfg, err := parseEngineConfig(data)
	cfg.configPath, _ = filepath.Abs(req.config)
	if err != nil {
		return out, err
	}
	index := -1
	for i, p := range cfg.platforms {
		if p.name == req.platform {
			index = i
		}
	}
	if index >= 0 && !req.replace {
		return out, fmt.Errorf("platform %s is already configured in %s; --replace replaces its entry", req.platform, req.config)
	}
	var previous *platformConfig
	if index >= 0 {
		kept := cfg.platforms[index]
		previous = &kept
		// The entry replaced is not resolved: its pin is what --replace
		// may be repairing. Every other platform is.
		cfg.platforms = append(cfg.platforms[:index:index], cfg.platforms[index+1:]...)
	}
	ref, b, err := pinBinding(cfg.catalog, req.binding)
	if err != nil {
		return out, err
	}
	// On --replace, every other platform naming the binding replaced is
	// re-pinned to the same catalog file in the same write: a binding's
	// file that changed leaves each of them on the old digest, which the
	// resolve below would refuse, so no one of them could be replaced in
	// turn. Each is then resolved against the new file like any platform
	// kept, and named in the output.
	if previous != nil {
		for i := range cfg.platforms {
			p := &cfg.platforms[i]
			if name, _, _ := strings.Cut(p.binding, "@"); name == req.binding && p.binding != ref {
				p.binding = ref
				req.repinned = append(req.repinned, p.name)
			}
		}
		sort.Strings(req.repinned)
	}
	// Every platform kept is resolved too: a pin the catalog no longer
	// digests to is found here, not at the next start.
	bindings, err := resolveEngineConfig(&cfg, host.account)
	if err != nil {
		return out, err
	}
	// A gcp-asset platform names its credentials.live.tokenSource, which
	// connect has no flag for, and connect does not write one without it:
	// the operator writes the entry (gcp_asset_binding.go).
	if b.live != nil && b.live.gcpAsset != nil {
		return out, fmt.Errorf("binding %s serves live by the gcp-asset shape, whose platform names credentials.live.tokenSource, which connect has no flag for; write the platform's entry in the configuration by hand (docs/design/engine-config.md)", ref)
	}
	// A binding with a path template is read from its placeholder's engine
	// version (31 for {id}, 33 for {numericId} and {alnumId}), and connect
	// raises no file to it: raising a file's version is a change to how all
	// of it reads, which is the operator's to make. The hint names the
	// version the refused placeholder needs.
	if needed, err := httpTemplatesMatch(b, ref, cfg.version); err != nil {
		return out, fmt.Errorf("%v; raise engineVersion to %q first", err, needed)
	}
	for _, op := range enabledMCPOperations(platformConfig{write: req.write}, b) {
		if err := currentToolOwners(op); err != nil {
			return out, err
		}
	}
	entry, err := newPlatformEntry(req, ref, b, host.account, cfg.version)
	if err != nil {
		return out, err
	}
	// The parameters the binding's templates are filled with: those given,
	// or, on --replace with none given, the entry's own, which connect
	// keeps as it keeps a decision policy. The binding judged and checked
	// is the resolved one, as serve resolves it.
	if len(entry.parameters) == 0 && previous != nil {
		entry.parameters = previous.parameters
	}
	if b, err = resolveParameters(b, entry.parameters, ref); err != nil {
		return out, fmt.Errorf("platform %s: %v", req.platform, err)
	}
	// A decision policy is the operator's own writing, and connect has no
	// flag for it: the entry replaced keeps it (ADR-0011), and a
	// replacement it would no longer fit -- no write, or a write binding
	// that does not name its tools -- is refused before anything is run,
	// never written without it.
	if previous != nil && previous.policies != nil {
		if !entry.write {
			return out, fmt.Errorf("platform %s carries a decisionPolicy, which --replace keeps, and the entry replacing it does not set --write; remove decisionPolicy from the file first, or give --write", req.platform)
		}
		entry.policies = previous.policies
		if err := policiesMatch(entry, b); err != nil {
			return out, fmt.Errorf("platform %s carries a decisionPolicy, which --replace keeps: %v", req.platform, err)
		}
	}
	// So is writeRequesters (engineVersion 18): an entry written without
	// it would admit every requester to the writes it restricted, so the
	// entry replaced keeps it, and a replacement it would no longer fit is
	// refused, never written without it.
	if previous != nil && previous.requesters != nil {
		if !entry.write {
			return out, fmt.Errorf("platform %s carries writeRequesters, which --replace keeps, and the entry replacing it does not set --write; remove writeRequesters from the file first, or give --write", req.platform)
		}
		entry.requesters = previous.requesters
		if err := requestersMatch(entry, b); err != nil {
			return out, fmt.Errorf("platform %s carries writeRequesters, which --replace keeps: %v", req.platform, err)
		}
	}
	// So is scope (engineVersion 20, ADR-0026), which connect has no flag
	// for: an entry written without it would serve requests that name no
	// scope identifier from the platform's sources, so the entry replaced
	// keeps it, and a replacement that sets --write, which a scope refuses,
	// is refused, never written without it.
	// scopes (engineVersion 59, ADR-0077) is the operator's map, which
	// connect neither writes nor keeps: an entry replaced without it would
	// serve no scope.
	if previous != nil && len(previous.scopes) > 0 {
		return out, fmt.Errorf("platform %s gives scopes, which connect does not write; edit the entry in the file", req.platform)
	}
	if previous != nil && previous.scope != "" {
		if entry.write {
			return out, fmt.Errorf("platform %s carries a scope, which --replace keeps, and a platform with a scope allows no write; remove scope from the file first, or replace the entry without --write", req.platform)
		}
		entry.scope = previous.scope
	}
	// So is artifact (engineVersion 22, ADR-0028), which connect has no flag
	// for: an entry written without it would keep every payload the
	// operator chose not to hold, so the entry replaced keeps it, and a
	// replacement that sets --write, which it refuses, is refused, never
	// written without it.
	if previous != nil && previous.notRetained {
		if entry.write {
			return out, fmt.Errorf("platform %s keeps no payload (artifact %q), which --replace keeps, and a platform that keeps no payload allows no write; remove artifact from the file first, or replace the entry without --write", req.platform, artifactNotRetained)
		}
		entry.notRetained = true
	}
	// So is a live operation's tokenStep (engineVersion 21, token_step.go),
	// which connect has no flag for: an entry written without it would send
	// the member the binding names in place of the token the step obtains,
	// so the entry replaced keeps it, and a replacement it would not fit --
	// no live credentials file, or a binding whose live operation is not of
	// the http shape or sends its credential under a header -- is refused,
	// never written without it.
	if previous != nil && previous.tokenStep != nil {
		if _, live := entry.credentials["live"]; !live {
			return out, fmt.Errorf("platform %s carries credentials.live.tokenStep, which --replace keeps, and the entry replacing it names no live credentials file; remove tokenStep from the file first, or give --credentials-file live=PATH", req.platform)
		}
		entry.tokenStep = previous.tokenStep
		if err := tokenStepMatch(entry, b); err != nil {
			return out, fmt.Errorf("platform %s carries credentials.live.tokenStep, which --replace keeps: %v", req.platform, err)
		}
	}
	// The entry as it is written, kept apart: judging the configuration
	// below replaces each credentials path in the entry with the path it
	// resolves to, which is not what the file will say.
	written := entry
	written.credentials = map[string]string{}
	for op, path := range entry.credentials {
		written.credentials[op] = path
	}
	written.environment = append([]string(nil), entry.environment...)
	written.parameters = entry.parameters
	// The configuration as it would be, held to every refusal serve
	// applies, and to the size serve reads, before anything is asked.
	candidate := cfg
	candidate.platforms = append(append([]platformConfig(nil), cfg.platforms...), entry)
	sort.Slice(candidate.platforms, func(i, j int) bool { return candidate.platforms[i].name < candidate.platforms[j].name })
	bindings[req.platform] = b
	// A platform fixed to a scope identifier, and one an MCP server that
	// names scopeFrom serves, takes live tools declared read-external
	// alone, and both starts refuse another (ADR-0044, ADR-0046): so is a
	// configuration connect would write.
	if err := scopedLiveReads(candidate, bindings); err != nil {
		return out, err
	}
	// The described operation's check captures descriptors unless the
	// operator said not to: the live operation's, or, for a binding with no
	// live operation, the write operation's of a platform that allows
	// writes (describedOperation). The size is judged with a pin in the
	// entry, which is what it holds if anything is captured.
	described := describedOperation(b, entry.write)
	capturing := described != nil && !req.noDescriptors
	if described != nil && described.taxonomies != nil && req.noDescriptors {
		return out, errors.New("V2 registration requires complete approved descriptors")
	}
	// With the PostgreSQL kind keeping the store, the configuration as it
	// would be is held to what the kind cannot serve yet, before anything
	// is asked (storage_kind.go). A capture is retained in the kind, in the
	// rows of the platform's scope (ADR-0071).
	if candidate.storage != nil {
		if err := storageRefusals(&candidate); err != nil {
			return out, err
		}
	}
	captureSource := req.platform + "/live"
	if b.live == nil {
		captureSource = req.platform + "/write"
	}
	placeholder := ""
	if capturing {
		placeholder = "sha256:" + strings.Repeat("0", 64)
	}
	text, err := renderPlatformEntry(data, req, ref, placeholder, entry.parameters)
	if err != nil {
		return out, err
	}
	if capturing && !b.hasOwnerDeclarations() {
		op := strings.TrimPrefix(captureSource, req.platform+"/")
		text, err = renderDescriptorStatements(text, req.platform, map[string]string{op: placeholder})
		if err != nil {
			return out, err
		}
	}
	if len(text) > maxEngineConfigBytes {
		return out, fmt.Errorf("the configuration with %s would exceed %d bytes, which serve does not read", req.platform, maxEngineConfigBytes)
	}
	statements, err := engineRefusals(&candidate, host)
	if err != nil {
		return out, err
	}
	out.statements = statements
	// The seed as serve judges it -- owned by this process, private,
	// regular, a seed -- so a connect does not succeed where the next
	// start would refuse; what is read is discarded.
	if _, err := loadSeed(candidate.seed); err != nil {
		return out, fmt.Errorf("seed: %v", err)
	}
	// The identity's key file, read as serve reads it at start, so a
	// connect does not succeed where the next start would refuse; what
	// is read is discarded.
	if _, err := loadIdentity(candidate.identity); err != nil {
		return out, err
	}
	// The paths serve makes, judged as serve would before making them.
	if err := preflightPathsOf(candidate.store, candidate.registry, candidate.decisionRecords, candidate.storage == nil); err != nil {
		return out, err
	}
	if err := validateEngineSandbox(candidate, bindings); err != nil {
		return out, err
	}
	sources := deriveSources(candidate, bindings)
	// Every adapter the sources launch, held as serve holds them at start,
	// and launched by the path it resolved to.
	if err := holdAdapterSources(sources, host); err != nil {
		return out, err
	}
	// Every source's user, held as serve holds them at start -- the
	// platforms already configured included, whose accounts may have
	// changed since they were written -- before any adapter is run.
	if err := host.switching(sources); err != nil {
		return out, err
	}
	if b.hasOwnerDeclarations() {
		return connectTaxonomyOperations(ctx, req, file, data, candidate, bindings, b, entry, written, previous, sources, check, out)
	}
	// The platform's own sources, each asked once; the first that cannot
	// answer ends the connect, and nothing is written.
	var names []string
	for name := range sources {
		if strings.HasPrefix(name, req.platform+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var captured liveCapture
	for _, name := range names {
		spec := sources[name]
		if name == captureSource && capturing {
			// Only the described operation's check captures: where there is
			// a live operation, a write operation's check may run under
			// other credentials, against another server. Each flag and its
			// value as one word.
			spec.check = append(append([]string(nil), spec.check...), "--descriptors-platform="+req.platform, "--descriptors-binding="+ref)
		}
		report, err := check(ctx, spec)
		if err != nil {
			return out, fmt.Errorf("%s: %v", name, err)
		}
		answer, err := describeSourceCheck(spec, report)
		if err != nil {
			return out, fmt.Errorf("%s: %v", name, err)
		}
		out.answers = append(out.answers, name+": "+answer)
		if name == captureSource && capturing {
			if captured, err = readCapture(report, req.platform, ref, described); err != nil {
				return out, fmt.Errorf("%s: %v", name, err)
			}
			for _, line := range captureLines(captured, described) {
				out.answers = append(out.answers, name+": "+line)
			}
		}
	}
	// A snapshot with a tool in it is published before any configuration
	// names it; one that captured no tool is not pinned.
	pin := ""
	statementPins := map[string]string{}
	var held *os.Root
	if captured.data != nil && len(captured.snap.names) > 0 {
		if pin, held, err = file.publishSnapshot(captured.data); err != nil {
			return out, err
		}
		defer held.Close()
		op := strings.TrimPrefix(captureSource, req.platform+"/")
		provenance, err := retainConnectedCapture(candidate, entry.scope, captured.data, op)
		if err != nil {
			return out, err
		}
		statementPins[op] = provenance.statement
	}
	if text, err = renderPlatformEntry(data, req, ref, pin, entry.parameters); err != nil {
		return out, err
	}
	if len(statementPins) > 0 {
		text, err = renderDescriptorStatements(text, req.platform, statementPins)
		if err != nil {
			return out, err
		}
	}
	if _, err := parseEngineConfig(text); err != nil {
		return out, fmt.Errorf("the configuration as written would not parse: %v", err)
	}
	// Compared with the snapshot the entry pinned before, when there is
	// one and it still verifies against its pin.
	if previous != nil && previous.descriptors != "" && capturing {
		prior, err := file.readPinnedSnapshot(previous.descriptors)
		if err != nil {
			out.answers = append(out.answers, captureSource+": descriptors: the previous snapshot does not verify against its pin, so nothing is compared: "+err.Error())
		} else {
			var allowedBefore map[string]bool
			if before, err := loadBinding(cfg.catalog, previous.binding); err == nil {
				if before, err = resolveParameters(before, previous.parameters, previous.binding); err == nil {
					if op := describedOperation(before, previous.write); op != nil {
						allowedBefore = map[string]bool{}
						for _, tool := range op.tools {
							allowedBefore[tool] = true
						}
					}
				}
			}
			for _, line := range compareLines(&prior, allowedBefore, captured, described) {
				out.answers = append(out.answers, captureSource+": "+line)
			}
		}
	}
	// The snapshots' directory is still the one the snapshot was kept in,
	// and the file is put in place only if it is still what was read: a
	// connect that raced this one is not written over.
	if beforeCommit != nil {
		beforeCommit()
	}
	if held != nil {
		// Judged last, immediately before the rename: the new file names
		// the snapshot, and the directory holding it must still be the
		// one its name names.
		file.beforeRename = func() error { return file.stillHeld(held) }
	}
	if err := file.replace(data, text); err != nil {
		var late errNotDurable
		if errors.As(err, &late) {
			out.written = req.config
		}
		return out, err
	}
	out.written = req.config
	if req.afterWrite != nil {
		if err := req.afterWrite(file); err != nil {
			return out, err
		}
	}
	if previous != nil {
		written.descriptors = pin
		out.after = repinLines(restartLines(*previous, written), req, ref)
	}
	return out, nil
}

// repinLines is the restart lines of a --replace, with a line for each
// platform re-pinned with the one replaced: the signer reads each one's
// binding, so a re-pin restarts both processes.
func repinLines(after []string, req connectRequest, ref string) []string {
	if len(req.repinned) == 0 {
		return after
	}
	lines := []string{"restart: what the signer reads changed (the binding of a platform re-pinned); restart both processes"}
	for _, name := range req.repinned {
		lines = append(lines, name+": re-pinned to "+ref+", the binding "+req.platform+" was replaced on")
	}
	return lines
}

// pinBinding reads a catalog entry by name and pins it: the reference the
// configuration will carry, and the binding those bytes hold.
func pinBinding(catalog, name string) (string, binding, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, "/\\@") || name == "." || name == ".." {
		return "", binding{}, fmt.Errorf("binding %q is not a catalog name", name)
	}
	path := filepath.Join(catalog, name+".json")
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return "", binding{}, fmt.Errorf("binding %s is not in the catalog %s: %v", name, catalog, err)
	}
	sum := sha256.Sum256(data)
	ref := name + "@sha256:" + hex.EncodeToString(sum[:])
	b, err := parseBinding(data)
	if err != nil {
		return "", binding{}, fmt.Errorf("binding %s: %v", ref, err)
	}
	if b.platform != name {
		return "", binding{}, fmt.Errorf("binding %s: the file names platform %q", ref, b.platform)
	}
	return ref, b, nil
}

// newPlatformEntry is the platform as the configuration will hold it,
// under the rules the parser applies to one it reads, with a credentials
// file for exactly the operations the binding offers.
func newPlatformEntry(req connectRequest, ref string, b binding, account func(name string) (int, string, error), version string) (platformConfig, error) {
	p := platformConfig{name: req.platform, binding: ref, user: req.user, endpoint: req.endpoint, write: req.write, credentials: map[string]string{}}
	// Everything written into the file is written as JSON text, which
	// carries only valid UTF-8: a byte that is not would come back as a
	// different path, or name.
	for _, s := range append(append([]string{req.platform, req.binding, req.user, req.endpoint}, req.environment...), req.parameters...) {
		if !utf8.ValidString(s) {
			return p, errors.New("a request value is not valid UTF-8; it could not be written as given")
		}
	}
	for op, path := range req.credentials {
		if !utf8.ValidString(op) || !utf8.ValidString(path) {
			return p, errors.New("a credentials path is not valid UTF-8; it could not be written as given")
		}
		credentials, err := cleanAbsolutePath("credentials-file "+op, path)
		if err != nil {
			return p, err
		}
		p.credentials[op] = credentials
	}
	if err := credentialsMatch(p.credentials, b, p.write); err != nil {
		return p, fmt.Errorf("platform %s: %v", req.platform, err)
	}
	p.httpTokenReuse = versionAtLeast(version, httpBatchVersion)
	if err := httpPlatformMatch(p, b); err != nil {
		return p, fmt.Errorf("platform %s: %v", req.platform, err)
	}
	if req.user == "" {
		return p, errors.New("user must name the OS user the platform's adapters run as")
	}
	seen := map[string]bool{}
	for _, pair := range req.environment {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsAny(value, "\n\x00") {
			return p, fmt.Errorf("environment %q is not KEY=VALUE", pair)
		}
		if sameEnvKey(key, "HOME") || sameEnvKey(key, "PATH") {
			return p, fmt.Errorf("environment may not set %s; HOME is the user's own and PATH the engine's", key)
		}
		if seen[key] {
			return p, fmt.Errorf("environment sets %s twice", key)
		}
		seen[key] = true
		p.environment = append(p.environment, key+"="+value)
	}
	for _, pair := range req.parameters {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			return p, fmt.Errorf("parameter %q is not NAME=VALUE", requestText(pair))
		}
		if _, twice := p.parameters[name]; twice {
			return p, fmt.Errorf("parameter %s is given twice", requestText(name))
		}
		if err := parameterProblem(name, value); err != nil {
			return p, err
		}
		if p.parameters == nil {
			p.parameters = map[string]string{}
		}
		p.parameters[name] = value
	}
	uid, home, err := account(req.user)
	if err != nil {
		return p, fmt.Errorf("platform %s: %v", req.platform, err)
	}
	p.uid, p.home = uid, home
	return p, nil
}

// runCheck starts the derived source's adapter with --check in front of
// its arguments, in its declared environment and its own process group,
// with nothing on stdin, and returns what it reported. A failure carries
// the adapter's first line of stderr, which is where an adapter says why.
func runCheck(ctx context.Context, spec sourceSpec) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout+checkGrace)
	defer cancel()
	path, err := exec.LookPath(spec.argv[0])
	if err != nil {
		return nil, fmt.Errorf("adapter could not be started: %v", err)
	}
	argv := append(append([]string{spec.argv[0], "--check", "--timeout=" + checkTimeout.String()}, spec.check...), spec.argv[1:]...)
	cmd, err := sandboxSourceCommand(ctx, spec, path, argv)
	if err != nil {
		return nil, err
	}
	cmd.Stdin = bytes.NewReader(nil)
	cmd.Env = sourceEnvironment(spec)
	group, err := prepareSourceProcess(cmd, spec.user)
	if err != nil {
		return nil, err
	}
	cmd.WaitDelay = sourceWaitDelay
	stdout := &boundedBuffer{limit: checkMaxOutput, stop: cancel}
	stderr := &boundedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := group.start(cmd); err != nil {
		group.reap()
		return nil, fmt.Errorf("adapter could not be started: %v", err)
	}
	waitErr := cmd.Wait()
	group.reap()
	if stdout.overflowed {
		return nil, fmt.Errorf("the adapter's report exceeds %d bytes", checkMaxOutput)
	}
	if waitErr != nil {
		if errors.Is(waitErr, exec.ErrWaitDelay) {
			return nil, errors.New("the adapter exited but left its output open past the deadline; a descendant is holding the pipe")
		}
		// An adapter that could not check writes why as a report of the
		// same shape; failing that, its first line of stderr says.
		if reason, ok := failedCheck(stdout.buf.Bytes()); ok {
			return nil, errors.New(reason)
		}
		first, _, _ := strings.Cut(strings.TrimSpace(stderr.buf.String()), "\n")
		if len(first) > 200 {
			first = first[:200]
		}
		if first == "" {
			first = waitErr.Error()
		}
		return nil, errors.New(first)
	}
	return stdout.buf.Bytes(), nil
}

// failedCheck reads the report of a check that did not succeed: its
// reason, when the bytes are such a report.
func failedCheck(report []byte) (string, bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(report, &top); err != nil || len(top) != 1 || len(top["check"]) == 0 {
		return "", false
	}
	var check struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(top["check"], &check); err != nil || check.Status != "failed" || check.Message == "" {
		return "", false
	}
	return check.Message, true
}

// remoteURL is the URL an mcp source's command line gives a remote server,
// --url=, as the engine resolved it; "" for a server the adapter runs.
func remoteURL(argv []string) string {
	for _, arg := range argv {
		if arg == "--" {
			break
		}
		if url, ok := strings.CutPrefix(arg, "--url="); ok {
			return url
		}
	}
	return ""
}

// describeCheck reads an adapter's report and says what the platform
// answered, in one line for the operator. url is the remote server's URL
// the source was given, "" for a server the adapter runs: the endpoint the
// report names must be that one, and the line names it, so the operator
// reads which tenant's server answered. A refusal names the endpoints it
// compares by their roles and repeats neither: a URL may carry, by
// mistake, what is never to be shown.
func describeCheck(shape string, report []byte, url string) (string, error) {
	who, raw, err := checkedAdapter(report)
	if err != nil {
		return "", err
	}
	var check struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Server  struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"server"`
		ProtocolVersion string   `json:"protocolVersion"`
		Endpoint        string   `json:"endpoint"`
		Tools           []string `json:"tools"`
		Probe           *struct {
			Tool     string `json:"tool"`
			Answered bool   `json:"answered"`
		} `json:"probe"`
		// Sandbox is the filesystem protection the server ran under at this
		// check, as a customer command reports it.
		Sandbox *struct {
			Mode    string `json:"mode"`
			Backend string `json:"backend"`
			State   string `json:"state"`
		} `json:"sandbox"`
	}
	if err := json.Unmarshal(raw, &check); err != nil {
		return "", errors.New("the adapter's report is not a check report")
	}
	switch shape {
	case "airbyte":
		return who + " answered " + check.Status + ": " + check.Message, nil
	case "mcp":
		if check.ProtocolVersion == "" {
			return "", errors.New("the adapter's report names no protocol version")
		}
		if check.Endpoint != url {
			if url == "" {
				return "", errors.New("the adapter reports an endpoint for a server it runs, which has none")
			}
			return "", errors.New("the endpoint the adapter reports is not the one the source was given; nothing it captured is kept")
		}
		server := strings.TrimSpace(check.Server.Name + " " + check.Server.Version)
		if server == "" {
			server = "an unnamed server"
		}
		line := who + ": "
		if url != "" {
			line += "endpoint " + url + ", "
		}
		line += "server " + server + ", protocol " + check.ProtocolVersion + ", tools " + strings.Join(check.Tools, ", ")
		if check.Probe != nil {
			if !check.Probe.Answered {
				return "", fmt.Errorf("the probe %q did not answer", check.Probe.Tool)
			}
			line += "; " + check.Probe.Tool + " answered"
		}
		if sb := check.Sandbox; sb != nil {
			line += "; sandbox " + sb.Mode + " under " + sb.Backend + ", " + sb.State
		}
		return line, nil
	}
	return "", fmt.Errorf("no check for shape %q", shape)
}

// checkedAdapter reads what every check report carries: one member, check,
// naming the adapter by its name and digest, its version where it has one,
// and the status succeeded. It returns the adapter as a line names it, and
// the check member for the shape's own reading.
func checkedAdapter(report []byte) (string, json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(report, &top); err != nil || len(top) != 1 || len(top["check"]) == 0 {
		return "", nil, errors.New("the adapter's report is not a check report")
	}
	var check struct {
		Adapter struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Digest  string `json:"digest"`
		} `json:"adapter"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(top["check"], &check); err != nil || check.Adapter.Name == "" || check.Adapter.Digest == "" {
		return "", nil, errors.New("the adapter's report is not a check report")
	}
	if check.Status != "succeeded" {
		return "", nil, fmt.Errorf("the adapter reported %q, not a success", check.Status)
	}
	who := check.Adapter.Name
	if check.Adapter.Version != "" {
		who += ":" + check.Adapter.Version
	}
	return who + " (" + check.Adapter.Digest + ")", top["check"], nil
}

// renderPlatformEntry is the configuration with the entry in it, as the
// engine writes its own form: the file re-read as a value, the platform
// set under platforms, the whole rendered with members in canonical order.
//
// An entry that pins a snapshot is a version-3 member, so a file of an
// earlier version is raised to version 3 exactly when the entry carries a
// pin, and parameters are a version-8 member, so it is raised to version 8
// exactly when the entry carries them; otherwise its version stays as it
// was found, and a later one is never lowered. The entry replaced keeps its
// decisionPolicy, its writeRequesters, its scope, its artifact and its live
// operation's tokenStep as written, which connect has no flag for (ADR-0011;
// write_requesters.go; ADR-0026; ADR-0028; ADR-0027);
// parameters are the ones connect resolved the binding with, the entry's
// own on --replace when none were given.
func renderPlatformEntry(data []byte, req connectRequest, ref, pin string, parameters map[string]string) ([]byte, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	obj, err := requireObject(v, "engine configuration")
	if err != nil {
		return nil, err
	}
	platformsValue, _ := obj.get("platforms")
	platforms, err := requireObject(platformsValue, "platforms")
	if err != nil {
		return nil, err
	}
	entry := newObject()
	entry.set("binding", vString(ref))
	credentials := newObject()
	ops := make([]string, 0, len(req.credentials))
	for op := range req.credentials {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	var replacedObj *vObject
	if replaced, ok := platforms.get(req.platform); ok {
		replacedObj, _ = replaced.(*vObject)
	}
	for _, op := range ops {
		file := newObject()
		file.set("file", vString(req.credentials[op]))
		// The token step the entry replaced kept, as written (connect
		// refused a replacement it would not fit).
		if replacedObj != nil {
			if was, ok := replacedObj.get("credentials"); ok {
				if wasObj, ok := was.(*vObject); ok {
					if wasOp, ok := wasObj.get(op); ok {
						if wasOpObj, ok := wasOp.(*vObject); ok {
							if step, ok := wasOpObj.get("tokenStep"); ok {
								file.set("tokenStep", step)
							}
						}
					}
				}
			}
		}
		credentials.set(op, file)
	}
	entry.set("credentials", credentials)
	entry.set("user", vString(req.user))
	if req.endpoint != "" {
		entry.set("endpoint", vString(req.endpoint))
	}
	if len(req.environment) > 0 {
		env := newObject()
		for _, pair := range req.environment {
			key, value, _ := strings.Cut(pair, "=")
			env.set(key, vString(value))
		}
		entry.set("environment", env)
	}
	if req.write {
		entry.set("write", vBool(true))
	}
	if len(parameters) > 0 {
		names := make([]string, 0, len(parameters))
		for name := range parameters {
			names = append(names, name)
		}
		sort.Strings(names)
		given := newObject()
		for _, name := range names {
			given.set(name, vString(parameters[name]))
		}
		entry.set("parameters", given)
		if version, _ := memberString(obj, "engineVersion"); !versionAtLeast(version, "8") {
			obj.set("engineVersion", vString("8"))
		}
	}
	if pin != "" {
		entry.set("descriptors", vString(pin))
		if version, _ := memberString(obj, "engineVersion"); !versionAtLeast(version, "3") {
			obj.set("engineVersion", vString("3"))
		}
	}
	if replaced, ok := platforms.get(req.platform); ok {
		if replacedObj, ok := replaced.(*vObject); ok {
			if policy, ok := replacedObj.get("decisionPolicy"); ok {
				entry.set("decisionPolicy", policy)
			}
			if requesters, ok := replacedObj.get("writeRequesters"); ok {
				entry.set("writeRequesters", requesters)
			}
			if scope, ok := replacedObj.get("scope"); ok {
				entry.set("scope", scope)
			}
			if artifact, ok := replacedObj.get("artifact"); ok {
				entry.set("artifact", artifact)
			}
		}
	}
	platforms.set(req.platform, entry)
	for _, name := range req.repinned {
		raw, _ := platforms.get(name)
		kept, err := requireObject(raw, "platform "+name)
		if err != nil {
			return nil, err
		}
		kept.set("binding", vString(ref))
	}
	var sb strings.Builder
	formatValue(&sb, obj, "")
	sb.WriteByte('\n')
	return []byte(sb.String()), nil
}

// configFile is the engine configuration held for one connect: its
// directory open, so every read, write beside it and rename is in that
// directory whatever a path component is swapped for meanwhile; a lock
// beside it, so one connect at a time writes; and the file judged as one
// this command can put in place.
type configFile struct {
	dir    *os.Root
	base   string
	mode   os.FileMode
	owner  fileOwnerIDs
	unlock func()
	// afterOpen, when set, runs between opening the file and judging the
	// entry: a test's way of putting another file in the entry's place
	// at exactly that moment.
	afterOpen func()
	// beforeRename, when set, is judged immediately before the rename
	// puts the new file in place, after it is written, synced and the old
	// one read again: what else the new file relies on is judged last.
	beforeRename func() error
}

// openEntry opens a name in the held directory as the entry it is: not a
// link, and the file opened the entry's own. The held directory follows a
// link that stays inside it whatever flag the open is given, so the entry
// is judged before the open and again after it, each time as the file
// opened: a link put in its place, even one to the same file under another
// name, is found by the second.
func openEntry(dir *os.Root, name string) (*os.File, os.FileInfo, error) {
	return openEntryJudged(dir, name, entryJudged)
}

// openEntryJudged is openEntry with judged, when set, run between judging
// the entry and opening it.
func openEntryJudged(dir *os.Root, name string, judged func(name string)) (*os.File, os.FileInfo, error) {
	return openEntryBy(dir, name, openNoFollow, judged)
}

// openEntryBy is openEntryJudged with the open its caller needs, which
// follows no link and blocks on nothing: openNoFollow to read, and the
// witness's openNoFollowAppend to read and append (witness_log.go).
func openEntryBy(dir *os.Root, name string, open func(*os.Root, string) (*os.File, error), judged func(name string)) (*os.File, os.FileInfo, error) {
	entry, err := dir.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if entry.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("is a symbolic link")
	}
	if judged != nil {
		judged(name)
	}
	file, err := open(dir, name)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	after, err := dir.Lstat(name)
	if err != nil || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(entry, info) || !os.SameFile(after, info) {
		file.Close()
		return nil, nil, errors.New("is not the file its name held a moment ago")
	}
	return file, info, nil
}

// entryJudged, when set, runs between judging an entry and opening it: a
// test's way of putting another file in its place at that moment.
// beforeCommit, when set, runs once the snapshot is kept and before the
// configuration is put in place.
var (
	entryJudged  func(name string)
	beforeCommit func()
)

// directorySynced and fileSyncing, when set, are a test's view of the
// writes: each directory sync, by name, with what it returns in place of
// the sync; and each file as it is about to be synced, so its mode and
// owner at that moment can be judged.
var (
	directorySynced func(name string) error
	fileSyncing     func(file *os.File)
)

// syncFile syncs a file written here.
func syncFile(file *os.File) error {
	if fileSyncing != nil {
		fileSyncing(file)
	}
	return file.Sync()
}

func openConfigFile(path string) (*configFile, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	f := &configFile{dir: dir, base: filepath.Base(path)}
	// The directory itself must be one nobody else could replace an entry
	// of: owned by root or by this process, and writable beyond its owner
	// only with the sticky bit -- else another user could swap the private
	// directory the new file is written in before the rename.
	if info, err := dir.Stat("."); err != nil {
		dir.Close()
		return nil, fmt.Errorf("engine configuration: %v", err)
	} else if err := parentHeld(info); err != nil {
		dir.Close()
		return nil, fmt.Errorf("engine configuration: %s %v", filepath.Dir(path), err)
	}
	info, err := f.regular()
	if err != nil {
		dir.Close()
		return nil, err
	}
	f.mode = info.Mode().Perm()
	f.owner = ownerIDsOf(info)
	unlock, err := lockBeside(dir, f.base, f.owner)
	if err != nil {
		dir.Close()
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	f.unlock = unlock
	return f, nil
}

// regular is the file's state, refused when it is a link or not a file:
// the operator names the file, and a link's owner would otherwise choose
// which file the entry lands in.
func (f *configFile) regular() (os.FileInfo, error) {
	info, err := f.dir.Lstat(f.base)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("engine configuration: %s is a symbolic link; name the file itself", filepath.Join(f.dir.Name(), f.base))
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("engine configuration: %s is not a regular file", filepath.Join(f.dir.Name(), f.base))
	}
	return info, nil
}

// read opens the file in the held directory without blocking, and reads
// the descriptor it holds only when that descriptor is the directory
// entry's own regular file: the entry judged and the file read are the
// same inode, so neither a link put in the file's place -- which the held
// directory would follow, within itself -- nor a FIFO, which would block,
// is read.
func (f *configFile) read() ([]byte, error) {
	file, err := openConfigForRead(f.dir, f.base)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	defer file.Close()
	if f.afterOpen != nil {
		f.afterOpen()
	}
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	entry, err := f.regular()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(entry, info) {
		return nil, fmt.Errorf("engine configuration: %s is not the regular file it was", filepath.Join(f.dir.Name(), f.base))
	}
	data, err := readBoundedFrom(file, f.base, maxEngineConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	return data, nil
}

// replace writes the content into a directory of this process's own,
// made beside the file for the purpose (0700, so no other user can swap
// what is in it), gives the new file the old one's mode and owner through
// the open descriptor, and renames it into place -- provided, read again
// just before the rename, the file still holds what the checks were run
// against. That holds against another connect, which takes the lock; an
// editor that does not is not held out, and its save in the instant
// between that read and the rename would be written over.
//
// The rename is the commit point. Everything before it leaves the old
// configuration in place; the configuration's directory is synced after
// it, and a failure there leaves the new file visible but perhaps not
// durable, which the error says (errNotDurable).
func (f *configFile) replace(read, content []byte) error {
	if _, err := f.regular(); err != nil {
		return err
	}
	private, cleanup, err := f.private()
	if err != nil {
		return err
	}
	defer cleanup()
	tmp := private + "/new"
	file, err := f.dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
	if err != nil {
		return fmt.Errorf("engine configuration: %v", err)
	}
	fail := func(err error) error {
		file.Close()
		return fmt.Errorf("engine configuration: %v", err)
	}
	if _, err := file.Write(content); err != nil {
		return fail(err)
	}
	// The mode as it was, whatever the umask narrowed it to at creation,
	// and the owner as it was -- a directory with the setgid bit would
	// otherwise give the file its group -- both through the descriptor,
	// so they land on the file written and not on a name; or the rename
	// does not happen: a file the signer could read must stay one it can
	// read. Both before the sync, so what is synced is the file as it
	// will stand.
	if err := file.Chmod(f.mode); err != nil {
		return fail(err)
	}
	if err := keepOwner(file, f.owner); err != nil {
		return fail(err)
	}
	if err := syncFile(file); err != nil {
		return fail(err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("engine configuration: %v", err)
	}
	current, err := f.read()
	if err != nil {
		return err
	}
	if !bytes.Equal(current, read) {
		return errors.New("engine configuration: the file changed while the checks ran; run connect again")
	}
	if f.beforeRename != nil {
		if err := f.beforeRename(); err != nil {
			return err
		}
	}
	if err := f.dir.Rename(tmp, f.base); err != nil {
		return fmt.Errorf("engine configuration: %v", err)
	}
	if err := f.syncDir("."); err != nil {
		return errNotDurable{err}
	}
	return nil
}

// errNotDurable is a failure after the commit point: the configuration
// was replaced, and may not survive a crash.
type errNotDurable struct{ err error }

func (e errNotDurable) Error() string {
	return "engine configuration: replaced, but its directory could not be synced, so the replacement may not survive a crash: " + e.err.Error()
}

// syncDir syncs a directory in the held one.
func (f *configFile) syncDir(name string) error {
	if directorySynced != nil {
		if err := directorySynced(name); err != nil {
			return err
		}
	}
	return syncDirectory(f.dir, name)
}

// private makes a directory of this process's own beside the file, 0700,
// so no other user can swap what is in it, and returns it with its
// removal.
func (f *configFile) private() (string, func(), error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", nil, err
	}
	name := f.base + ".connect-" + hex.EncodeToString(suffix[:])
	if err := f.dir.Mkdir(name, 0o700); err != nil {
		return "", nil, fmt.Errorf("engine configuration: %v", err)
	}
	return name, func() { f.dir.RemoveAll(name) }, nil
}

const (
	snapshotMode    os.FileMode = 0o644
	snapshotDirMode os.FileMode = 0o755
)

// snapshotDir is the directory the configuration's snapshots are kept in,
// named from the configuration's own name, beside it and on its
// filesystem; no configuration member names it.
func (f *configFile) snapshotDir() string { return f.base + ".descriptors" }

// publishSnapshot keeps a snapshot beside the configuration, named by its
// digest, before any configuration names it, and returns its pin with the
// snapshots' directory held open (docs/design/tool-descriptors.md,
// "Writing, and the crash story"):
//
//  1. the directory, made when it is not there -- mode 0755, the
//     configuration's owner -- or found and held to what the frontend
//     verifies, then held open as the entry it is, and the configuration's
//     directory synced, so the entry survives a crash before anything
//     names it;
//  2. the snapshot kept in the held directory as a blob of the filesystem
//     kind (fsHeldPins.putBlob): written under a staging name no snapshot
//     has, given its final mode and owner, and synced;
//  3. linked to <hex>.json in the held directory, which never replaces a
//     name. A name already taken is reused only when it is a regular file,
//     of that mode and owner, that digests to its name, and it is synced.
//     The staging name is removed, and the held directory synced.
//
// Every step is in the held directory, so a name swapped for a link to it
// meanwhile changes nothing; the caller judges the name again before the
// configuration is put in place (stillHeld).
func (f *configFile) publishSnapshot(data []byte) (string, *os.Root, error) {
	// A snapshot is given the configuration's owner, and the MCP server
	// refuses one that belongs to its own user or group.
	if frontendOwns(f.owner) {
		return "", nil, fmt.Errorf("descriptors: the configuration belongs to the MCP server's own user or group (%d), and a snapshot given its owner would be refused at the server's start", frontendUID)
	}
	held, err := f.holdSnapshotDirectory(true)
	if err != nil {
		return "", nil, err
	}
	pin, err := f.pins(held).putBlob(data)
	if err != nil {
		held.Close()
		return "", nil, err
	}
	return pin, held, nil
}

// pins is the held snapshots' directory as a blob space of the filesystem
// kind.
func (f *configFile) pins(held *os.Root) fsHeldPins {
	return fsHeldPins{dir: held, name: f.snapshotDir(), owner: f.owner, synced: func() error { return f.syncHeld(held) }}
}

// holdSnapshotDirectory holds the snapshots' directory open: made, when
// publishing and it is not there, or found and held to what the frontend
// verifies; judged before it is opened and again after, each time as the
// directory opened, so a link put in its place is found. When publishing,
// the configuration's directory is then synced, whether the directory was
// made now or by a connect that may have stopped before its own sync.
func (f *configFile) holdSnapshotDirectory(publishing bool) (*os.Root, error) {
	dir := f.snapshotDir()
	entry, err := f.dir.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && publishing {
		if err := f.makeSnapshotDirectory(dir); err != nil {
			return nil, err
		}
		entry, err = f.dir.Lstat(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	if entry.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("descriptors: %s is a symbolic link", dir)
	}
	if err := snapshotHeld(entry, f.owner, true); err != nil {
		return nil, fmt.Errorf("descriptors: %s %v", dir, err)
	}
	if entryJudged != nil {
		entryJudged(dir)
	}
	held, err := f.dir.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	if err := f.stillHeld(held); err != nil {
		held.Close()
		return nil, err
	}
	opened, err := held.Stat(".")
	if err != nil || !os.SameFile(entry, opened) {
		held.Close()
		return nil, fmt.Errorf("descriptors: %s is not the directory its name held a moment ago", dir)
	}
	if publishing {
		if err := f.syncDir("."); err != nil {
			held.Close()
			return nil, fmt.Errorf("descriptors: the configuration's directory could not be synced: %v", err)
		}
	}
	return held, nil
}

// stillHeld is why the snapshots' directory's name no longer names the
// directory held, or nil: not a link, and the directory held.
func (f *configFile) stillHeld(held *os.Root) error {
	dir := f.snapshotDir()
	opened, err := held.Stat(".")
	if err != nil {
		return fmt.Errorf("descriptors: %v", err)
	}
	named, err := f.dir.Lstat(dir)
	if err != nil || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(named, opened) {
		return fmt.Errorf("descriptors: %s is not the directory its name held a moment ago", dir)
	}
	return nil
}

// makeSnapshotDirectory makes the snapshots' directory, mode 0755, with the
// configuration's owner, set through its descriptor.
func (f *configFile) makeSnapshotDirectory(dir string) error {
	if err := f.dir.Mkdir(dir, snapshotDirMode); err != nil {
		return fmt.Errorf("descriptors: %v", err)
	}
	made, err := openNoFollow(f.dir, dir)
	if err != nil {
		return fmt.Errorf("descriptors: %v", err)
	}
	defer made.Close()
	if err := made.Chmod(snapshotDirMode); err != nil {
		return fmt.Errorf("descriptors: %v", err)
	}
	if err := keepOwner(made, f.owner); err != nil {
		return fmt.Errorf("descriptors: %v", err)
	}
	return nil
}

// syncHeld syncs the held directory.
func (f *configFile) syncHeld(held *os.Root) error {
	if directorySynced != nil {
		if err := directorySynced(f.snapshotDir()); err != nil {
			return err
		}
	}
	return syncDirectory(held, ".")
}

func (f *configFile) close() {
	if f.unlock != nil {
		f.unlock()
	}
	f.dir.Close()
}

// formatValue writes a value as indented JSON with members in canonical
// order: the form the engine writes its configuration in.
func formatValue(sb *strings.Builder, v value, indent string) {
	switch x := v.(type) {
	case *vObject:
		if len(x.names) == 0 {
			sb.WriteString("{}")
			return
		}
		names := append([]string(nil), x.names...)
		sort.Strings(names)
		sb.WriteString("{\n")
		for i, name := range names {
			sb.WriteString(indent + "  ")
			writeCanonicalString(sb, name)
			sb.WriteString(": ")
			formatValue(sb, x.byName[name], indent+"  ")
			if i+1 < len(names) {
				sb.WriteByte(',')
			}
			sb.WriteByte('\n')
		}
		sb.WriteString(indent + "}")
	case vArray:
		if len(x) == 0 {
			sb.WriteString("[]")
			return
		}
		sb.WriteString("[\n")
		for i, item := range x {
			sb.WriteString(indent + "  ")
			formatValue(sb, item, indent+"  ")
			if i+1 < len(x) {
				sb.WriteByte(',')
			}
			sb.WriteByte('\n')
		}
		sb.WriteString(indent + "]")
	default:
		x.canonWrite(sb)
	}
}
