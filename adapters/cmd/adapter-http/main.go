// Command adapter-http is the gateway's HTTP-shaped adapter, spawned by
// `gateway serve` as a source declared with `--source-shape NAME=http`
// (SPEC.md §6). It reads the canonical arguments on stdin -- which path
// under the endpoint, by which method, with what query and body -- sends
// that one request with the credential it holds, and writes one envelope
// on stdout.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"adapters/httpsource"
	"adapters/internal/redact"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// repeated is a flag given more than once, each value kept in order: a
// header per --header, since a header's value may carry a comma.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, " ") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "--connection-worker" {
		return worker(args[1:], stdin, stdout)
	}
	return runOnce(args, stdin, stdout, stderr, nil)
}
func runOnce(args []string, stdin io.Reader, stdout, stderr io.Writer, conn *httpsource.Connection) int {
	fs := flag.NewFlagSet("adapter-http", flag.ContinueOnError)
	// A flag diagnostic is the operator's own command line quoted back, and
	// it is bounded before it is written: a credential belongs in the
	// credentials file and never on this line, and the redactor cannot yet
	// know one, since the file's path is what the flags name. The listing of
	// this command's own flags quotes nothing of that line, so it goes to
	// stderr whole, after the diagnostic it follows: the guidance each flag
	// carries is what an operator asking how to run the command came for,
	// and a bound on the listing cut it off at the fourth flag.
	var flagOut bytes.Buffer
	fs.SetOutput(&flagOut)
	writeFlagDiagnostic := func() {
		if flagOut.Len() > 0 {
			fmt.Fprint(stderr, redact.Diagnostic(flagOut.String(), false, nil))
			flagOut.Reset()
		}
	}
	defer writeFlagDiagnostic()
	fs.Usage = func() {
		writeFlagDiagnostic()
		fmt.Fprintln(stderr, "Usage of adapter-http:")
		fs.SetOutput(stderr)
		fs.PrintDefaults()
		fs.SetOutput(&flagOut)
	}
	endpoint := fs.String("endpoint", "", "base URL every request is sent under: https, or http on a loopback host (required)")
	credentials := fs.String("credentials", "", "path of a JSON object of strings holding the endpoint's credential")
	bearer := fs.String("bearer", "", "the credentials member sent as Authorization: Bearer")
	credentialHeader := fs.String("credential-header", "", "NAME=MEMBER: the header NAME sent with that credentials member as its value")
	var headers, responseHeaders, pathHeaders repeated
	fs.Var(&pathHeaders, "path-header", "fixed path and headers tuple, repeatable")
	maxBody := fs.Int64("max-body", 0, "canonical POST body bound in bytes")
	fs.Var(&responseHeaders, "response-header", "approved provider quota header to report in a separate JSON line")
	fs.Var(&headers, "header", "NAME=VALUE sent on every request; may be given more than once")
	paths := fs.String("paths", "", "the only paths a request may name, comma-separated (required)")
	alnumIDCase := fs.String("alnum-id-case", "", "mixed has a path's {alnumId} segment admit upper-case letters too, case preserved (ADR-0045, Amendment A2); without it {alnumId} is lowercase letters and digits alone")
	methods := fs.String("methods", "POST", "the methods a request may name, comma-separated: GET, POST")
	reportFailure := fs.Bool("report-failure", false, "prefix a failed exchange with status and timeout metadata")
	reportLimit := fs.Bool("report-output-limit", false, "exit 12 on oversized answers and envelopes")
	batchProfile := fs.String("batch-profile", "", "opt in to graph-v1 independent read batching")
	maxOutput := fs.Int64("max-output", 1<<20, "bound on the envelope in bytes; keep it at or below the gateway's --source-max-output")
	timeout := fs.Duration("timeout", 20*time.Second, "time allowed for the request. The gateway's source timeout (thirty seconds by default, or the --source-timeout given that source) starts before the adapter does, so keep this under it, with further margin for that start and for the adapter's report: the margin is what a request reaching this deadline needs to be reported rather than killed")
	caFile := fs.String("ca-file", "", "PEM file of the only roots trusted for the endpoint, instead of the system's")
	check := fs.Bool("check", false, "hold the configuration and credentials to their rules and reach the endpoint, then report on stdout instead of reading a request; nothing is minted from the report")
	checkPath := fs.String("check-path", "", "with --check, a path to GET, which must answer 2xx; without it the check is the TLS handshake alone")
	tokenEndpoint := fs.String("token-endpoint", "", "token step: the token endpoint an access token is obtained from by the client-credentials grant with a client assertion (https, or http on a loopback host); the token is sent as the bearer, in place of --bearer and --credential-header")
	clientID := fs.String("client-id", "", "token step: the client identifier, the assertion's iss and sub")
	assertionKey := fs.String("assertion-key", "", "token step: the credentials member holding a PKCS #8 PEM private key the assertion is signed with: RSA of 2048 bits or more (RS256, or PS256 by --assertion-alg) or EC P-256 (ES256)")
	assertionAlg := fs.String("assertion-alg", "", "token step, with --assertion-key: RS256 or PS256 for an RSA key, in place of the algorithm the key's type gives (RS256 for RSA, ES256 for P-256); an EC key takes neither")
	assertionX5T := fs.String("assertion-x5t", "", "token step, with --assertion-key: the certificate's SHA-1 thumbprint, base64url, sent as the assertion header's x5t")
	assertionX5TS256 := fs.String("assertion-x5t-s256", "", "token step, with --assertion-key: the certificate's SHA-256 thumbprint, base64url, sent as the assertion header's x5t#S256")
	federatedTokenFile := fs.String("federated-token-file", "", "token step: a file whose content, read at each token request, is the client assertion, in place of --assertion-key")
	federatedTokenDir := fs.String("federated-token-dir", "", "token step, with --federated-token-file: the directory the file is found again under at each token request, its links followed within it; the file's own directory when not given")
	metadataAudience := fs.String("federated-token-metadata-audience", "", "token step: the audience of an identity token asked, at each token request, of the platform's metadata server at its fixed address, which is the client assertion, in place of --assertion-key and --federated-token-file; the credentials file holds sealKey")
	serviceAccount := fs.String("signed-by-service-account", "", "token step: the service account the credentials API, at its fixed address, signs a JWT-bearer assertion as, authenticated by the compute's access token from the platform's metadata server, in place of --client-id, --assertion-key and the federated forms; with --token-subject and --token-scope; the credentials file holds sealKey")
	subject := fs.String("token-subject", "", "token step, with --signed-by-service-account: the subject the assertion names, which the service account acts as")
	tokenScope := fs.String("token-scope", "", "token step: the scope the token request asks for; with --signed-by-service-account, the assertion's scope, of the read-only Admin SDK scopes alone")
	tokenScopeRule := fs.String("token-scope-rule", "", "token step, with --signed-by-service-account: readonly holds --token-scope to the read-only rule, each scope https://www.googleapis.com/auth/ and a name ending .readonly that is not refused by name, in place of the five Admin SDK scopes (ADR-0045, Amendment A1)")
	errorCodeAt := fs.String("error-code-at", "", "the member names, joined by \".\", from a refusing answer's top JSON object to the endpoint's error code, read from at most 4 KiB of its body (ADR-0047)")
	expiredCodes := fs.String("expired-codes", "", "with --error-code-at, STATUS:CODE pairs, comma-separated, of a 4xx and the endpoint's error code that mean the reference the request sent has expired, reported as one (exit 8)")
	accessCodes := fs.String("access-codes", "", "with --error-code-at, the endpoint's error codes, comma-separated, an answer of 401 or 403 reports beside its status (exit 10); any other is reported as \"unlisted\"")
	identityAudience := fs.String("identity-token-audience", "", "identity token step (ADR-0067): the audience of an identity token asked of the platform's metadata server at its fixed address, which is itself the bearer, in place of --bearer, --credential-header and every other token step flag; the credentials file holds sealKey alone")
	sealScope := fs.String("token-seal-scope", "", "token step: the scope identifier of a platform with scopes the step is run for; the sealed token's key is derived for it (gateway ADR-0077)")
	tokenOnly := fs.Bool("token-only", false, "token step: obtain an access token and write it on stdout sealed under a key derived from the step's credential, instead of reading a request; an acquisition is then handed it in "+httpsource.SealedTokenVariable)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *endpoint == "" || *paths == "" {
		fmt.Fprintln(stderr, "usage: adapter-http --endpoint URL --paths /A,/B [--alnum-id-case mixed] [--check [--check-path /P]] [--credentials FILE (--bearer MEMBER | --credential-header NAME=MEMBER)] [--header NAME=VALUE]... [--methods GET,POST] [--batch-profile graph-v1] [--ca-file FILE] [--max-output BYTES] [--report-output-limit] [--response-header NAME]... [--timeout D] [--error-code-at A.B (--expired-codes S:C,... | --access-codes C,...)...] [--token-endpoint URL --client-id ID (--assertion-key MEMBER [--assertion-alg RS256|PS256] [--assertion-x5t T | --assertion-x5t-s256 T] | --federated-token-file FILE [--federated-token-dir DIR] | --federated-token-metadata-audience AUDIENCE) [--token-scope S] [--token-seal-scope SCOPE] [--token-only] | --token-endpoint URL --signed-by-service-account SA --token-subject S --token-scope S [--token-scope-rule readonly] [--token-only] | --identity-token-audience AUDIENCE [--token-only]]")
		return 2
	}
	if *checkPath != "" && !*check {
		fmt.Fprintln(stderr, "adapter-http: --check-path is for --check")
		return 2
	}
	if *tokenOnly && *check {
		fmt.Fprintln(stderr, "adapter-http: --token-only and --check are two runs")
		return 2
	}
	errorCodes, err := httpsource.ParseErrorCodes(*errorCodeAt, *expiredCodes, *accessCodes)
	if err != nil {
		fmt.Fprintln(stderr, "adapter-http:", err)
		return 2
	}
	if *alnumIDCase != "" && *alnumIDCase != "mixed" {
		fmt.Fprintln(stderr, "adapter-http: --alnum-id-case is mixed")
		return 2
	}
	cfg := httpsource.Config{Connection: conn, BatchProfile: *batchProfile,
		MixedCaseIDs: *alnumIDCase == "mixed",
		Endpoint:     *endpoint, Credentials: *credentials, Bearer: *bearer, CredentialHeader: *credentialHeader,
		Headers: headers, PathHeaders: pathHeaders, MaxBody: *maxBody, Paths: split(*paths), Methods: split(*methods), MaxOutput: *maxOutput, CAFile: *caFile,
		CheckPath: *checkPath, ErrorCodes: errorCodes,
	}
	if *tokenEndpoint != "" || *clientID != "" || *assertionKey != "" || *federatedTokenFile != "" || *federatedTokenDir != "" || *metadataAudience != "" || *serviceAccount != "" || *subject != "" || *assertionAlg != "" || *assertionX5T != "" || *assertionX5TS256 != "" || *tokenScope != "" || *tokenScopeRule != "" || *identityAudience != "" || *sealScope != "" || *tokenOnly {
		cfg.Token = &httpsource.TokenStep{Endpoint: *tokenEndpoint, ClientID: *clientID, KeyMember: *assertionKey, FederatedTokenFile: *federatedTokenFile,
			FederatedTokenDir: *federatedTokenDir, MetadataAudience: *metadataAudience, ServiceAccount: *serviceAccount, Subject: *subject, X5T: *assertionX5T, X5TS256: *assertionX5TS256, Algorithm: *assertionAlg, Scope: *tokenScope, ScopeRule: *tokenScopeRule, IdentityAudience: *identityAudience, SealScope: *sealScope}
		// A sealed token is for an acquisition; a check and the token
		// step alone obtain their own.
		if !*check && !*tokenOnly {
			cfg.SealedToken = os.Getenv(httpsource.SealedTokenVariable)
		}
	}
	if *reportFailure {
		cfg.Observation = &httpsource.Observation{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	// One boundary for every diagnostic this command writes: redacted against
	// every scalar of the credentials file, and bounded. A diagnostic raised
	// before the acquisition was prepared -- a request naming a member after
	// the credential, a configuration refused for a path -- crosses it too.
	secrets := httpsource.Secrets(cfg)
	diagnostic := func(err error) string { return redact.Diagnostic(err.Error(), false, secrets) }
	// A token step's failure exits with its kind's status, which is how
	// the gateway tells "no credential", "token refused" and "the source
	// refused the token" apart without reading the text.
	// A throttled answer (429 or 503, from the source's endpoint or the
	// token step's) exits with its own status and reports the class and
	// the bounded wait on stdout beside it, so the gateway can answer its
	// caller with the class; the diagnostic on stderr is unchanged.
	failed := func(err error) int {
		if *reportFailure {
			// Fixed-size sideband, after any quota line. The normal exit
			// status and class-specific report still govern token handling.
			fmt.Fprintf(stdout, "HTTP:%03d:%t\n", cfg.Observation.Status, cfg.Observation.Timeout || errors.Is(ctx.Err(), context.DeadlineExceeded))
		}
		if (*reportLimit || *reportFailure) && errors.As(err, new(*httpsource.OutputLimitError)) {
			return 12
		}
		var throttled *httpsource.Throttled
		if errors.As(err, &throttled) {
			stdout.Write(throttled.Report())
			return httpsource.ThrottledStatus
		}
		// An expired reference (410 from the source's endpoint) exits with
		// its own status and reports the class alone on stdout beside it;
		// the diagnostic on stderr is unchanged.
		var expired *httpsource.ReferenceExpired
		if errors.As(err, &expired) {
			stdout.Write(expired.Report())
			return httpsource.ReferenceExpiredStatus
		}
		// An access refusal (401 or 403 from the source's endpoint, a 401
		// only where no token step obtained the token sent) exits with its
		// own status and reports the status and the listed code, or
		// "unlisted", on stdout beside it; the diagnostic is unchanged.
		var refused *httpsource.AccessRefused
		if errors.As(err, &refused) {
			stdout.Write(refused.Report())
			return httpsource.AccessRefusedStatus
		}
		var failure *httpsource.TokenFailure
		if errors.As(err, &failure) {
			return int(failure.Kind)
		}
		return 1
	}
	var out []byte
	if *tokenOnly {
		sealed, err := httpsource.ObtainSealed(ctx, cfg)
		if err != nil {
			fmt.Fprintln(stderr, "adapter-http: token step:", diagnostic(err))
			return failed(err)
		}
		out = sealed
	} else if *check {
		// No request is read: the check is the operator's, not an
		// acquisition, and stdin is whatever they left attached.
		report, err := httpsource.Check(ctx, cfg)
		if err != nil {
			// The reason goes to stdout as a report of the same shape,
			// for the caller that reads reports, and to stderr for the
			// operator; the exit status says the endpoint did not answer.
			reason := diagnostic(err)
			fmt.Fprintln(stderr, "adapter-http: check:", reason)
			stdout.Write(httpsource.FailedCheck(reason))
			return 1
		}
		out = report
	} else {
		req, err := httpsource.ParseRequest(stdin)
		if err != nil {
			fmt.Fprintln(stderr, "adapter-http:", diagnostic(err))
			return 1
		}
		if len(responseHeaders) > 0 {
			cfg.ResponseHeaders = responseHeaders
			cfg.ProviderHeaders = make(map[string][]string)
		}
		envelope, err := httpsource.Acquire(ctx, cfg, req)
		if cfg.ProviderHeaders != nil {
			if writeErr := json.NewEncoder(stdout).Encode(cfg.ProviderHeaders); writeErr != nil {
				return 1
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, "adapter-http:", diagnostic(err))
			return failed(err)
		}
		out = envelope
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, "adapter-http: write stdout:", err)
		return 1
	}
	return 0
}

// split divides a comma-separated list, dropping empty items.
func split(list string) []string {
	var out []string
	for _, item := range strings.Split(list, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
