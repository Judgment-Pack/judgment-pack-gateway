package main

// Drift between the two units' configurations (ADR-0075 §6). With
// mcp.signer, each forward of the front's carries Gateway-Front-Configuration:
// sha256:<hex>, the digest of the configuration the front has in force. The
// signer admits nothing on it, since a front that is taken over can send
// any value: it compares the digest with its own configuration in force,
// says each change of the result on its stderr, and gives the last one on
// /posture's front-configuration line. Nothing of the configuration's
// content is sent, said or answered: a digest alone.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// protectionFrontConfiguration is the posture line a serving signer with
// mcp.signer adds after front-reach: whether the front's last forward named
// the configuration in force here.
const protectionFrontConfiguration = "front-configuration"

// The states of the front's configuration, as the signer last compared it.
const (
	frontConfigurationSame      = "same"
	frontConfigurationDiffers   = "differs"
	frontConfigurationOutOfForm = "out-of-form"
)

// frontDrift is what the front's forwards said of its configuration: the
// state of the last one compared, the front's digest where it differs, and
// since when the forwards have not named the configuration in force.
type frontDrift struct {
	mu       sync.Mutex
	state    string
	differs  string
	partFrom time.Time
}

// frontConfigurationDigest is the hex digest a forward's
// Gateway-Front-Configuration values name: one header of sha256: and 64
// lower-case hex digits, or false.
func frontConfigurationDigest(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	digest, ok := strings.CutPrefix(values[0], "sha256:")
	return digest, ok && isLowerHexOfLen(digest, 64)
}

// configurationInForce is the SHA-256 of the configuration file this
// signer has in force, as /posture's configuration line names it but after
// a rotation, where that line names the document the rotation built and
// this the file's own (#708); "" where it reads none again (no re-read).
func (g *gatewayService) configurationInForce() string {
	if g.reread == nil {
		return ""
	}
	if v := g.reread.view.Load(); v != nil {
		return v.fileDigest
	}
	return ""
}

// noteFrontConfiguration compares one admitted forward's
// Gateway-Front-Configuration with the configuration in force here, and
// says on stderr where the result is not the last one's: the same, the
// front's digest where it differs, or a value out of form. The call is
// served whatever it says.
func (g *gatewayService) noteFrontConfiguration(values []string, now time.Time) {
	inForce := g.configurationInForce()
	if inForce == "" {
		return
	}
	state, differs := frontConfigurationSame, ""
	switch digest, ok := frontConfigurationDigest(values); {
	case !ok:
		state = frontConfigurationOutOfForm
	case digest != inForce:
		state, differs = frontConfigurationDiffers, digest
	}
	d := &g.frontDrift
	d.mu.Lock()
	changed := d.state != state || d.differs != differs
	if state != frontConfigurationSame && (d.state == "" || d.state == frontConfigurationSame) {
		d.partFrom = now
	}
	d.state, d.differs = state, differs
	d.mu.Unlock()
	if !changed || g.reports == nil {
		return
	}
	switch state {
	case frontConfigurationSame:
		g.reports.trafficf("front: configuration: same as in force")
	case frontConfigurationDiffers:
		g.reports.trafficf("front: configuration: differs from the one in force (sha256:%s)", differs)
	default:
		g.reports.trafficf("front: configuration: the forward's %s is not one header of sha256: and 64 lower-case hex digits, and is not compared", frontConfigurationHeader)
	}
}

// frontConfigurationLines is /posture's front-configuration line, where
// mcp.signer is configured: not-applicable before the first forward
// compared, enforced where the last one named the configuration in force,
// and partial, with the seconds since the forwards parted from it, where it
// did not. It names no digest; without mcp.signer there is no line.
func (g *gatewayService) frontConfigurationLines() []postureLine {
	if g.frontReach == nil {
		return nil
	}
	d := &g.frontDrift
	d.mu.Lock()
	state, from := d.state, d.partFrom
	d.mu.Unlock()
	seconds := int64(time.Since(from) / time.Second)
	switch state {
	case "":
		return []postureLine{{protectionFrontConfiguration, postureNotApplicable,
			"no forward of the MCP front's has been compared with the configuration in force here since the start"}}
	case frontConfigurationSame:
		return []postureLine{{protectionFrontConfiguration, postureEnforced,
			"the MCP front's last forward named the configuration in force here"}}
	case frontConfigurationDiffers:
		return []postureLine{{protectionFrontConfiguration, posturePartial,
			fmt.Sprintf("the MCP front's last forward named a configuration other than the one in force here, as its forwards have for %d seconds: deliver the changed file to both units", seconds)}}
	}
	return []postureLine{{protectionFrontConfiguration, posturePartial,
		fmt.Sprintf("the MCP front's last forward named its configuration in no digest of the form sha256:<hex>, so it was not compared; its forwards have not named the configuration in force here for %d seconds", seconds)}}
}

// frontConfigurationValue is the Gateway-Front-Configuration the front
// sends on each forward with mcp.signer: sha256: and the digest of its
// configuration in force; "" where it reads none again (no re-read), and
// the header is not sent.
func (s *mcpServer) frontConfigurationValue() string {
	if s.reread == nil {
		return ""
	}
	if d := s.reread.digestNow.Load(); d != nil {
		return "sha256:" + *d
	}
	return ""
}

// mcpSnapshotNotTakenApart is the front's sentence, with mcp.signer, where
// the signer refuses the snapshot the front has in force (ADR-0075 §6):
// across two units either may have taken the file first, so it says
// neither has.
const mcpSnapshotNotTakenApart = "the server and the engine have not both taken this configuration yet; send the call again"

// snapshotNotTaken is the front's sentence where the signer refuses the
// snapshot it has in force: the neutral one with mcp.signer, and
// ADR-0073's without it.
func (s *mcpServer) snapshotNotTaken() string {
	if s.front != nil {
		return mcpSnapshotNotTakenApart
	}
	return mcpSnapshotNotTaken
}
