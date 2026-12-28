package main

// The streamable HTTP transport of the MCP server (docs/design/mcp-server.md,
// "Transport profile"): one endpoint, JSON responses only, the checks in the
// stated order, each before the next; and the protected-resource metadata
// document where RFC 9728 derives it, readable without a bearer.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const mcpEndpoint = "/mcp"

// mcpWriteJSON writes one JSON body with a status.
func mcpWriteJSON(w http.ResponseWriter, status int, body any) {
	out, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// httpHandler is the transport.
func (s *mcpServer) httpHandler() http.Handler {
	mux := http.NewServeMux()
	if s.cfg.mcp.resource != "" {
		mux.HandleFunc(metadataPath(s.cfg.mcp.resource), func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				s.frontRefuse(w, http.StatusMethodNotAllowed, codeMethodNotAllowed, map[string]any{"error": "method not allowed"})
				return
			}
			mcpWriteJSON(w, http.StatusOK, s.metadataDocument())
		})
	}
	mux.HandleFunc(mcpEndpoint, s.serveMCP)
	// from refusalLogVersion each refusal writes its line after its
	// answer (ADR-0074)
	return refusalLogHandler(s.refusalLog, frontRefusalRoute, mux)
}

// challenge is the frontend's own: the bearer scheme and where the
// metadata document is, so a conforming client discovers where to get a
// token.
func (s *mcpServer) challenge(w http.ResponseWriter) {
	if s.cfg.mcp.resource != "" {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+metadataURL(s.cfg.mcp.resource)+`"`)
	} else {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
}

// refuseUnread answers a request refused before its body is read, and
// closes the connection after it: the body is not waited for, and a body
// never read cannot be mistaken for the next request.
func (s *mcpServer) refuseUnread(w http.ResponseWriter, status int, code string, body map[string]any) {
	w.Header().Set("Connection", "close")
	s.frontRefuse(w, status, code, body)
}

// serveMCP answers one request under the ordered checks.
func (s *mcpServer) serveMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("MCP-Protocol-Version", mcpProtocolVersion)
	// 1. Origin: present and not admitted, 403 before the body is read;
	// present twice, or present and empty, is not an origin this server
	// admits either -- only the header's absence says "no browser"
	if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || !s.originAllowed(origins[0])) {
		s.refuseUnread(w, http.StatusForbidden, codeOriginRefused, map[string]any{"error": "origin not admitted"})
		return
	}
	// 2. Authorization: refused at the transport, with the challenge
	token := bearerToken(r.Header.Get("Authorization"))
	if err := s.verifyBearer(token); err != nil {
		s.challenge(w)
		s.refuseUnread(w, http.StatusUnauthorized, codeUnauthenticated, map[string]any{"error": err.Error()})
		return
	}
	// 3. the protocol version, when named: named once, and as the one
	// this server speaks -- present and empty, or named twice, is no
	// version this server speaks
	if versions := r.Header.Values("MCP-Protocol-Version"); len(versions) > 0 && (len(versions) != 1 || versions[0] != mcpProtocolVersion) {
		s.refuseUnread(w, http.StatusBadRequest, codeProtocolVersionRefused, map[string]any{"error": "the protocol version named is not the one this server speaks, " + mcpProtocolVersion})
		return
	}
	// 4. the body bound, on every method: what is over it is refused
	// whether or not the method reads it
	if r.ContentLength > mcpMaxMessageBytes {
		s.refuseUnread(w, http.StatusRequestEntityTooLarge, codeMessageTooLarge, map[string]any{"error": "the message exceeds the bound"})
		return
	}
	if s.beforeBody != nil {
		s.beforeBody()
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, mcpMaxMessageBytes+1))
	if err != nil {
		s.frontRefuse(w, http.StatusBadRequest, codeMessageUnreadable, map[string]any{"error": "the body could not be read"})
		return
	}
	if len(body) > mcpMaxMessageBytes {
		s.frontRefuse(w, http.StatusRequestEntityTooLarge, codeMessageTooLarge, map[string]any{"error": "the message exceeds the bound"})
		return
	}
	// the request is read: from here the answer has the queue's wait, the
	// forward's deadline and the margin, whatever the body took
	_ = http.NewResponseController(w).SetWriteDeadline(s.now().Add(s.responseBudget()))
	// 5 and 6. the transport session: absent on anything but a POST of
	// initialize, 400; unknown, expired or ended, 404, on any method. An
	// initialize that names a live session is a request on that session,
	// which answers that it is initialized already.
	sid := r.Header.Get("Mcp-Session-Id")
	initializing := false
	if sid == "" && r.Method == http.MethodPost {
		if req, perr := parseMCPMessage(body); perr == nil && req.method == "initialize" && req.id != nil {
			initializing = true
		}
	}
	var sess *mcpSession
	if sid == "" && !initializing {
		s.frontRefuse(w, http.StatusBadRequest, codeTransportSessionRequired, map[string]any{"error": "Mcp-Session-Id is required"})
		return
	}
	if sid != "" {
		sess = s.lookupSession(sid)
		if sess == nil {
			s.frontRefuse(w, http.StatusNotFound, codeTransportSessionUnknown, map[string]any{"error": "no such session"})
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		// 7. no stream is offered
		w.Header().Set("Allow", "POST, DELETE")
		s.frontRefuse(w, http.StatusMethodNotAllowed, codeMethodNotAllowed, map[string]any{"error": "this server answers POST with JSON and offers no stream"})
		return
	case http.MethodDelete:
		// 8. the transport session ends; no receipt session is sealed by it
		s.endSession(sid)
		mcpWriteJSON(w, http.StatusOK, map[string]any{"ended": sid})
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		s.frontRefuse(w, http.StatusMethodNotAllowed, codeMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	// 9. JSON must be acceptable
	if !acceptsJSON(r.Header.Values("Accept")) {
		s.frontRefuse(w, http.StatusNotAcceptable, codeNotAcceptable, map[string]any{"error": "this server answers application/json"})
		return
	}
	// 10. initialize opens a session, unless the sessions are all open or
	// admission is closed; the session is published only when the
	// initialize succeeds, and dropped when it does not
	if initializing {
		sess = s.openSession()
		if sess == nil {
			s.frontRefuse(w, http.StatusServiceUnavailable, codeSessionsFull, map[string]any{"error": "every transport session is open, or admission is closed; try again later"})
			return
		}
	}
	// a delegated call's headers are read from this request alone and go
	// with its one message (mcp_delegation.go)
	delegation := delegationOf(r.Header)
	table := s.table()
	delegation.passthrough, delegation.table = passthroughGiven(r.Header, table.passthroughNames), &table
	outcome := s.handleWith(r.Context(), sess, token, delegation, body)
	if initializing {
		if outcome.initialized {
			w.Header().Set("Mcp-Session-Id", sess.id)
		} else {
			s.endSession(sess.id)
		}
	}
	if outcome.refusal != nil {
		// the line of the message's refusal, written after the answer
		// below, whatever its status (ADR-0074 §5)
		noteFrontRefusal(w, *outcome.refusal)
	}
	if outcome.transport != nil {
		// the signer's refusal of the token is the transport's refusal,
		// with this server's challenge
		s.challenge(w)
		body := map[string]any{"error": outcome.transport.reason}
		if s.answerCodes() {
			body["code"] = codeUnauthenticated
		}
		mcpWriteJSON(w, outcome.transport.status, body)
		return
	}
	if outcome.rejected {
		// an input that is not a request and cannot be accepted -- a
		// notification or a response of the wrong shape, or neither -- is
		// an error status, with the JSON-RPC error that says why
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(outcome.rejection)
		return
	}
	if outcome.response == nil {
		// 12. a notification or a client's response: accepted, no body
		w.WriteHeader(http.StatusAccepted)
		return
	}
	// 11. a request
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(outcome.response)
}

// originAllowed admits an origin the configuration names exactly, or,
// when the configuration names none at all, any loopback origin; an
// origin that is not spelled as one is admitted by neither.
func (s *mcpServer) originAllowed(origin string) bool {
	if validOrigin(origin) != nil {
		return false
	}
	if s.cfg.mcp.originsGiven {
		for _, o := range s.cfg.mcp.origins {
			if o == origin {
				return true
			}
		}
		return false
	}
	u, _ := url.Parse(origin)
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// qvalue is RFC 9110 §12.4.2's grammar for a weight: 0 with up to three
// decimals, or 1 with up to three zeros.
var qvalue = regexp.MustCompile(`^(0(\.[0-9]{0,3})?|1(\.0{0,3})?)$`)

// acceptsJSON says whether application/json is acceptable under the
// Accept header's values by RFC 9110 §12.5.1: every field value is read,
// a range's parameters other than q make it apply only to a response
// with those parameters -- which this server's answer never has -- the
// most specific applicable range decides, a quality of zero excludes, and
// a weight outside the grammar makes the header one this server cannot
// read. No header accepts all.
func acceptsJSON(values []string) bool {
	joined := strings.TrimSpace(strings.Join(values, ","))
	if joined == "" {
		return true
	}
	best, bestSpecificity := -1.0, -1
	for _, item := range splitQuoted(joined, ',') {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		fields := splitQuoted(item, ';')
		mediaRange := strings.ToLower(strings.TrimSpace(fields[0]))
		q := 1.0
		parameterized := false
		for _, p := range fields[1:] {
			p = strings.TrimSpace(p)
			name, value, _ := strings.Cut(p, "=")
			if strings.EqualFold(strings.TrimSpace(name), "q") {
				spelled := strings.TrimSpace(value)
				if !qvalue.MatchString(spelled) {
					return false
				}
				q = 0
				if spelled[0] == '1' {
					q = 1
				} else if len(spelled) > 2 {
					for i, digit := range spelled[2:] {
						q += float64(digit-'0') / math.Pow(10, float64(i+1))
					}
				}
				continue
			}
			// a media-type parameter: the range is for a response that
			// carries it, and none of this server's does
			parameterized = true
		}
		if parameterized {
			continue
		}
		specificity := -1
		switch mediaRange {
		case "application/json":
			specificity = 2
		case "application/*":
			specificity = 1
		case "*/*":
			specificity = 0
		}
		if specificity > bestSpecificity {
			bestSpecificity, best = specificity, q
		}
	}
	return bestSpecificity >= 0 && best > 0
}

// splitQuoted splits on a separator outside quoted strings.
func splitQuoted(s string, sep byte) []string {
	var parts []string
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && inQuote && i+1 < len(s):
			b.WriteByte(c)
			i++
			b.WriteByte(s[i])
		case c == '"':
			inQuote = !inQuote
			b.WriteByte(c)
		case c == sep && !inQuote:
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	parts = append(parts, b.String())
	return parts
}

// --- transport sessions --------------------------------------------------

func (s *mcpServer) idle() time.Duration { return time.Duration(s.cfg.mcp.idleSeconds) * time.Second }

// openSession opens one, after dropping the expired, unless the bound is
// reached or admission is closed.
func (s *mcpServer) openSession() *mcpSession {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gate.closed {
		return nil
	}
	for id, sess := range s.sessions {
		if now.Sub(sess.lastUsed) > s.idle() {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) >= s.cfg.mcp.sessions {
		return nil
	}
	sess := s.newSession()
	s.sessions[sess.id] = sess
	return sess
}

// lookupSession finds a live session and marks it used; an expired one is
// dropped and not found.
func (s *mcpServer) lookupSession(id string) *mcpSession {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return nil
	}
	if now.Sub(sess.lastUsed) > s.idle() {
		delete(s.sessions, id)
		return nil
	}
	sess.lastUsed = now
	return sess
}

func (s *mcpServer) endSession(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// httpServer is the transport's server with its own deadlines, which bound
// a connection past the four configured bounds: a request's headers and
// body may take no longer than the read timeout; an answer may not be
// held open past the queue's wait, the forward's deadline and a margin
// from the moment the body is read (the handler sets that deadline
// itself, since the server's own write timeout starts at the headers and
// would count the body against the answer) with the server's ceiling the
// sum of the two; an idle connection is closed after a minute; and the
// headers are bounded.
func (s *mcpServer) httpServer() *http.Server {
	return &http.Server{
		Handler:           s.httpHandler(),
		ReadHeaderTimeout: s.readTimeout / 3,
		ReadTimeout:       s.readTimeout,
		WriteTimeout:      s.readTimeout + s.responseBudget(),
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// OPTIONS * goes to the handler, as on serve's listeners
		// (listenerServer), and is not answered 200 by net/http ahead of
		// it: its route table answers 400, and the line is written
		DisableGeneralOptionsHandler: true,
		// what net/http would log itself -- an accept error, a handler's
		// panic -- carries addresses; it reaches the diagnostics stream as
		// a category and nothing of the line
		ErrorLog: log.New(serverDiagnostics{s}, "", 0),
	}
}

// serverDiagnostics turns net/http's own log lines into categories on the
// diagnostics stream: the line's text, which names addresses, is dropped.
type serverDiagnostics struct{ s *mcpServer }

func (d serverDiagnostics) Write(p []byte) (int, error) {
	line := string(p)
	category := "the HTTP server reported an error"
	switch {
	case strings.Contains(line, "Accept error"):
		category = "the HTTP server could not accept a connection, and retries"
	case strings.Contains(line, "panic serving"):
		category = "a request's handler panicked"
	case strings.Contains(line, "superfluous response.WriteHeader"):
		category = "a handler wrote its header twice"
	}
	d.s.diag("mcp: %s", category)
	return len(p), nil
}

// listenHTTP serves the transport on the configured address until the
// context ends.
func (s *mcpServer) listenHTTP(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.cfg.mcp.listen)
	if err != nil {
		return err
	}
	server := s.httpServer()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
