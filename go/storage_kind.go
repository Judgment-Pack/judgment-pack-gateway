package main

// The storage member (engineVersion 24, docs/adr/0032-a-configuration-names-its-storage-kind.md):
// the kind that keeps the store and the seal registry. Without it the
// filesystem kind keeps them at store and registry, as before the member;
// with it naming the PostgreSQL kind (store_pg.go, docs/postgresql-store.md)
// the configuration names no store and no registry path, and the kind's
// connection string is named by reference alone -- a file held as the
// seed's file is, or an environment variable -- and never written in the
// configuration, a message, a description or a receipt.
//
// What reads the filesystem store directly, and not through the store
// contract, is not available with the PostgreSQL kind yet: each is refused
// by name (errStorageKindUnsupported), at the configuration's load where the
// configuration asks for it and at the command or the request otherwise, so
// none reads an empty directory in the kind's place.

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"
	"time"
)

const storagePostgreSQL = "postgresql"

// storageSpec is the storage member as read.
type storageSpec struct {
	kind string
	// file is the absolute path of the file that holds the connection
	// string, or "" when environment names it.
	file string
	// environment is the name of the variable that holds it, or "".
	environment string
	connections int
	operation   time.Duration
	// startWait is how long a start waits for the start lease another
	// instance holds (engineVersion 25, handover.go); zero refuses the start
	// at once, as before the member.
	startWait time.Duration
	// several is storage.instances "several" (engineVersion 26,
	// store_pg_lease.go): instances in this mode serve the database beside
	// one another, each session held by the instance that admitted its
	// first call; false, the default, keeps one instance per database.
	several bool
	// drain is storage.drainSeconds (engineVersion 65, ADR-0084): how long a
	// stopping instance keeps serving the sessions it holds, refusing every
	// other call, before the stop of handover.go; zero, the default, is the
	// stop as it was. Only in the several-instances mode.
	drain time.Duration
	// handOver is storage.handOver (engineVersion 66, ADR-0084 decision 3):
	// the stopping mark, the answer session_handing_over, and the hand-over
	// records written at a clean stop. Only in the several-instances mode;
	// false, the default, is the stop and the answers as before.
	handOver bool
	// connectionWait is storage.connectionWaitSeconds (engineVersion 68,
	// gateway #772): the longest a request's store step that comes before
	// its source and before any write of its own waits for a pooled
	// connection (admission_wait.go); zero waits until the operation's
	// deadline, as before.
	connectionWait time.Duration
	// version is the configuration's engineVersion: from
	// storeSocketLoginVersion the connection string may take the socket
	// form (pgsocket.go).
	version string
	// connectorUser is storage.connectorUser (engineVersion 53): the uid,
	// beside root, that may own the socket of the socket form and listen on
	// it; 0 where the configuration names none.
	connectorUser int
	// heldApart are the uids that may not own that socket, each with who
	// runs as it: every platform's user and grant user and the MCP server's
	// (holdStoreSocketApart); the gateway's own is added at the connection
	// string's read.
	heldApart map[int]string
	// groupMembers are the accounts that may not be members of a group the
	// socket gives write to (holdStoreSocketApart).
	groupMembers []pgSocketMember
	// byCommand is a login a store command was given by its flags and held
	// to the configuration (storeConnectionSpec): connectorUser is the
	// run-time login's connector, so a command's own login over TCP beside
	// it is admitted, as before the command held its login to it (#671).
	byCommand bool
}

var storageMembers = map[string]bool{"kind": true, "connection": true, "connections": false, "operationSeconds": false, "startWaitSeconds": false, "instances": false, "connectorUser": false, "drainSeconds": false, "handOver": false, "connectionWaitSeconds": false}

// maxConnectorUID bounds storage.connectorUser: a uid the kernel reports,
// short of the 32-bit value that means none.
const maxConnectorUID = 1<<31 - 2

// maxStartWait bounds startWaitSeconds: past the longest drain of the
// instance that hands over (operationSeconds at most, and the stop's grace)
// and the takeover of a crashed one's lease, with room for an orchestrator
// that stops the old instance late.
const maxStartWait = 3600 * time.Second

// maxDrain bounds storage.drainSeconds (ADR-0084).
const maxDrain = 600

// storageEnvironmentName is the form of a variable's name the member takes:
// what every shell and platform reads as one.
var storageEnvironmentName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`)

// errStorageKindUnsupported is every refusal of a command, a member or a
// request that reads the filesystem store directly while the PostgreSQL
// kind keeps it.
var errStorageKindUnsupported = errors.New("storage-kind-unsupported")

func storageUnsupported(what string) error {
	return fmt.Errorf("%w: %s is not available with the PostgreSQL storage kind yet (docs/postgresql-store.md, \"Not available with this kind yet\")", errStorageKindUnsupported, what)
}

// parseStorage reads the storage member.
func parseStorage(v value, version string) (*storageSpec, error) {
	if !versionAtLeast(version, "24") {
		return nil, fmt.Errorf("storage is a version-24 member; engineVersion %s has no storage", version)
	}
	obj, err := requireObject(v, "storage")
	if err != nil {
		return nil, err
	}
	if err := exactlyMembers(obj, storageMembers, "storage"); err != nil {
		return nil, err
	}
	kind, err := requireString(obj, "kind")
	if err != nil || kind != storagePostgreSQL {
		return nil, fmt.Errorf("storage.kind is %q; without storage the filesystem kind keeps the store at store and registry", storagePostgreSQL)
	}
	spec := &storageSpec{kind: kind, connections: pgDefaultConnections, operation: pgDefaultOperation, version: version}
	connectionValue, _ := obj.get("connection")
	connection, err := requireObject(connectionValue, "storage.connection")
	if err != nil {
		return nil, err
	}
	if err := exactlyMembers(connection, map[string]bool{"file": false, "environment": false}, "storage.connection"); err != nil {
		return nil, err
	}
	_, byFile := connection.get("file")
	_, byEnvironment := connection.get("environment")
	switch {
	case byFile == byEnvironment:
		return nil, errors.New("storage.connection names the connection string by one reference: file, an absolute path, or environment, a variable's name")
	case byFile:
		if spec.file, err = requireAbsolutePath(connection, "file"); err != nil {
			return nil, fmt.Errorf("storage.connection.%v", err)
		}
	default:
		name, err := requireString(connection, "environment")
		if err != nil || !storageEnvironmentName.MatchString(name) {
			return nil, errors.New("storage.connection.environment is a variable's name: capital letters, digits and _, not starting with a digit, at most 128")
		}
		spec.environment = name
	}
	if n, present, err := integerMember(obj, "connections"); err != nil {
		return nil, errors.New("storage.connections must be an integer")
	} else if present {
		if n < 1 || n > pgMaxConnections {
			return nil, fmt.Errorf("storage.connections %d is outside 1 to %d", n, pgMaxConnections)
		}
		spec.connections = int(n)
	}
	if n, present, err := integerMember(obj, "operationSeconds"); err != nil {
		return nil, errors.New("storage.operationSeconds must be an integer")
	} else if present {
		if n < 1 || n > 600 {
			return nil, fmt.Errorf("storage.operationSeconds %d is outside 1 to 600", n)
		}
		spec.operation = time.Duration(n) * time.Second
	}
	if n, present, err := integerMember(obj, "startWaitSeconds"); present {
		if !versionAtLeast(version, "25") {
			return nil, fmt.Errorf("storage.startWaitSeconds is a version-25 member; engineVersion %s has no storage.startWaitSeconds", version)
		}
		if err != nil {
			return nil, errors.New("storage.startWaitSeconds must be an integer")
		}
		if n < 1 || n > int64(maxStartWait/time.Second) {
			return nil, fmt.Errorf("storage.startWaitSeconds %d is outside 1 to %d", n, int64(maxStartWait/time.Second))
		}
		spec.startWait = time.Duration(n) * time.Second
	}
	if v, present := obj.get("instances"); present {
		if !versionAtLeast(version, "26") {
			return nil, fmt.Errorf("storage.instances is a version-26 member; engineVersion %s has no storage.instances", version)
		}
		mode, ok := v.(vString)
		if !ok || (mode != "one" && mode != "several") {
			return nil, errors.New(`storage.instances is "one", one instance per database, or "several", instances serving the database beside one another`)
		}
		spec.several = mode == "several"
	}
	if _, present := obj.get("drainSeconds"); present {
		if !versionAtLeast(version, drainVersion) {
			return nil, fmt.Errorf("storage.drainSeconds is a version-%s member; engineVersion %s has no storage.drainSeconds", drainVersion, version)
		}
		if !spec.several {
			return nil, errors.New(`storage.drainSeconds is for storage.instances "several": a stopping instance of the one-instance mode serves nothing while the next one waits for the lease`)
		}
		n, _, err := integerMember(obj, "drainSeconds")
		if err != nil {
			return nil, errors.New("storage.drainSeconds must be an integer")
		}
		if n < 0 || n > maxDrain {
			return nil, fmt.Errorf("storage.drainSeconds %d is outside 0 to %d", n, maxDrain)
		}
		spec.drain = time.Duration(n) * time.Second
	}
	if v, present := obj.get("handOver"); present {
		if !versionAtLeast(version, handOverVersion) {
			return nil, fmt.Errorf("storage.handOver is a version-%s member; engineVersion %s has no storage.handOver", handOverVersion, version)
		}
		if !spec.several {
			return nil, errors.New(`storage.handOver is for storage.instances "several": only that mode records the instance that holds each session`)
		}
		on, ok := v.(vBool)
		if !ok {
			return nil, errors.New("storage.handOver is true or false")
		}
		spec.handOver = bool(on)
	}
	if _, present := obj.get("connectionWaitSeconds"); present {
		if !versionAtLeast(version, connectionWaitVersion) {
			return nil, fmt.Errorf("storage.connectionWaitSeconds is a version-%s member; engineVersion %s has no storage.connectionWaitSeconds", connectionWaitVersion, version)
		}
		n, _, err := integerMember(obj, "connectionWaitSeconds")
		if err != nil {
			return nil, errors.New("storage.connectionWaitSeconds must be an integer")
		}
		// shorter than the operation, or it would bound nothing
		// (pgKind.transact)
		switch most := int64(spec.operation/time.Second) - 1; {
		case most < 1:
			return nil, errors.New("storage.connectionWaitSeconds is for a storage.operationSeconds of 2 or more: the wait is shorter than the operation")
		case n < 1 || n > most:
			return nil, fmt.Errorf("storage.connectionWaitSeconds %d is outside 1 to %d, one less than storage.operationSeconds", n, most)
		}
		spec.connectionWait = time.Duration(n) * time.Second
	}
	if _, present := obj.get("connectorUser"); present {
		if !versionAtLeast(version, storeSocketLoginVersion) {
			return nil, fmt.Errorf("storage.connectorUser is a version-%s member; engineVersion %s has no storage.connectorUser", storeSocketLoginVersion, version)
		}
		n, _, err := integerMember(obj, "connectorUser")
		if err != nil || n < 1 || n > maxConnectorUID {
			return nil, fmt.Errorf("storage.connectorUser is the uid of the connector that owns the store's Unix socket, an integer from 1 to %d; root owns one without it", maxConnectorUID)
		}
		spec.connectorUser = int(n)
	}
	return spec, nil
}

// holdStoreSocketApart records the uids no owner of the store's socket may
// be -- each platform's user and grant user, and the MCP server's -- once
// the platforms' users are resolved, and refuses a connectorUser that is
// one of them.
func holdStoreSocketApart(cfg *engineConfig) error {
	if cfg.storage == nil {
		return nil
	}
	held, members := storeSocketHeldApart(cfg.platforms)
	cfg.storage.groupMembers = members
	if who, isHeld := held[cfg.storage.connectorUser]; isHeld {
		return fmt.Errorf("engine configuration: storage.connectorUser is uid %d, %s; the connector runs as a user of its own", cfg.storage.connectorUser, who)
	}
	// the gateway's own user, held apart at each connect (storageConnection):
	// refused here too, so the load says so rather than every connect
	if cfg.storage.connectorUser != 0 && cfg.storage.connectorUser == os.Geteuid() {
		return fmt.Errorf("engine configuration: storage.connectorUser is uid %d, the gateway's own user; the connector runs as a user of its own", cfg.storage.connectorUser)
	}
	cfg.storage.heldApart = held
	return nil
}

// storageRefusals refuses, at the configuration's load, what the
// configuration asks for that reads the filesystem store directly, while
// the PostgreSQL kind keeps it. A platform's scope is not among them: the
// kind keeps each scope identifier's rows apart (ADR-0033). (A source's
// environment is its HOME, the platform's own name=value pairs and PATH
// (deriveSources): it never takes the connection string's variable from the
// engine's, which the start removes besides.)
func storageRefusals(cfg *engineConfig) error {
	if cfg.storage == nil {
		return nil
	}
	if cfg.witness != nil {
		return storageUnsupported("witness, which keeps its files beside the registry on disk,")
	}
	// a hand-over record goes to a sink that takes seals as the "3"
	// envelope of kind session-handover (ADR-0084, decision 3), which a sink
	// of delivery "2" does not read
	if cfg.storage.handOver && cfg.receiptSink != nil && cfg.receiptSink.seals && !cfg.receiptSink.deliveryV3 {
		return errors.New(`engine configuration: storage.handOver delivers each hand-over record to the receipt sink as a deliveryVersion "3" envelope; with receiptSink.seals, set receiptSink.deliveryVersion "3"`)
	}
	// sealOpenAtStart is admitted: the start seals on the kind once it holds
	// the start lease (seal_open_pg.go)
	// a platform's descriptorStatements are admitted: the kind keeps the
	// capture they pin in the rows of the platform's scope (ADR-0071)
	// a write is admitted from the engine version that serves /act on the
	// kind (actOnPostgreSQLVersion; ADR-0086, decision 6), and refused
	// below it as before
	writesAdmitted := cfg.storage.kind == storagePostgreSQL && versionAtLeast(cfg.version, actOnPostgreSQLVersion)
	for _, p := range cfg.platforms {
		if p.write && !writesAdmitted {
			return storageUnsupported(fmt.Sprintf("platform %s's write: true, whose actions keep their journal and evidence on disk,", p.name))
		}
	}
	return nil
}

// refuseUnderPostgreSQL is a command's refusal of a configuration whose
// store the PostgreSQL kind keeps, for a command that reads the
// filesystem store directly.
func refuseUnderPostgreSQL(cfg engineConfig, command string) error {
	if cfg.storage == nil {
		return nil
	}
	return storageUnsupported(command)
}

// storageConnection reads the connection string the member names and parses
// it. Nothing of the string is in an error: a parse that fails says so in a
// fixed sentence (errPgDSN). A variable read is removed from this process's
// environment, so nothing the gateway starts inherits it.
func storageConnection(spec *storageSpec) (pgDSN, error) {
	var text string
	if spec.file != "" {
		raw, err := openSeed(spec.file)
		if err != nil {
			return pgDSN{}, fmt.Errorf("storage.connection.file %s is held as the seed's file is: %v", spec.file, err)
		}
		if len(raw) > maxSeedFileBytes {
			return pgDSN{}, fmt.Errorf("storage.connection.file %s is larger than %d bytes", spec.file, maxSeedFileBytes)
		}
		text = string(raw)
	} else {
		value, present := os.LookupEnv(spec.environment)
		if !present || value == "" {
			return pgDSN{}, fmt.Errorf("storage.connection.environment names %s, which is not set", spec.environment)
		}
		text = value
		if err := os.Unsetenv(spec.environment); err != nil {
			return pgDSN{}, fmt.Errorf("storage.connection.environment: %s could not be removed from the environment", spec.environment)
		}
	}
	d, err := parsePgDSN(strings.TrimSpace(text))
	if err != nil {
		return pgDSN{}, fmt.Errorf("storage.connection: %w", err)
	}
	if d.socketDir == "" {
		if spec.connectorUser != 0 && !spec.byCommand {
			return pgDSN{}, errors.New("storage.connectorUser names the connector whose Unix socket the connection string reaches, and the connection string names a host over TCP, not the socket form (host= a directory)")
		}
		return d, nil
	}
	if spec.version == "" {
		return pgDSN{}, fmt.Errorf("storage.connection: the socket form of the connection string (host= a directory) is a version-%s form, and no engine configuration states a version; give --config naming the engine configuration, of engineVersion %s or later", storeSocketLoginVersion, storeSocketLoginVersion)
	}
	if !versionAtLeast(spec.version, storeSocketLoginVersion) {
		return pgDSN{}, fmt.Errorf("storage.connection: the socket form of the connection string (host= a directory) is a version-%s form; engineVersion %s takes a host over TCP and a password", storeSocketLoginVersion, spec.version)
	}
	// the gateway's own user: a source given no user of its own runs as it
	policy := &pgSocketPolicy{connector: spec.connectorUser, own: map[int]string{os.Geteuid(): "the gateway's own user"},
		heldApart: maps.Clone(spec.heldApart), group: os.Getegid(), members: spec.groupMembers}
	d.socket = policy
	return d, nil
}

// openStorageKind opens the PostgreSQL kind the member names, held to its
// conditions at its start (pgKind.holdsItsConditions).
func openStorageKind(spec *storageSpec) (*pgKind, error) {
	d, err := storageConnection(spec)
	if err != nil {
		return nil, err
	}
	return openPgKind(pgOptions{dsn: d, connections: spec.connections, operation: spec.operation})
}

// storageStartLine is the start's line for the kind: which kind keeps the
// store and the registry, and the reference its connection string was read
// by -- never the string, nor any part of it.
func storageStartLine(spec *storageSpec) string {
	if spec.file != "" {
		return fmt.Sprintf("storage: the PostgreSQL storage kind keeps the store and the registry; its connection string was read from the file %s", spec.file)
	}
	return fmt.Sprintf("storage: the PostgreSQL storage kind keeps the store and the registry; its connection string was read from the environment variable %s, removed from this process's environment", spec.environment)
}
