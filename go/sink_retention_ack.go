package main

// The receipt sink's signed acknowledgment of a seal (engineVersion 68,
// receiptSink.retentionAcks; ADR-0048, amendment of 2026-12-22, §1; ADR-0049,
// amendment of 2026-12-22; gateway #764, part B). With the member on, each
// seal delivered to the sink asks for a retention-ack line, and the sink's
// answer acknowledges the seal only where it carries one: the line of
// docs/design/engine-config.md ("Retention by acknowledgment"), signed under
// a key retention.acknowledgedBy pins, naming this seal's session, signature
// and count. The gateway checks it as gateway retain does, keeps it in the
// store before the seal's forwarding marker is removed, and gateway retain
// --acknowledgments-kept reads it back and checks it again: what the serving
// process wrote is never taken on its word. Without the member nothing here
// runs, and a seal's delivery and answer are as before.

import (
	"fmt"
)

// sinkRetentionAcksVersion is the engine configuration version that admits
// receiptSink.retentionAcks: 68, the version that gives retention its 1-day
// window (shortWindowVersion), so both come at one version. engine.go lists
// 68 in engineVersions once, as shortWindowVersion.
const sinkRetentionAcksVersion = shortWindowVersion

// protectionRetentionAcks is the posture line the member adds.
const protectionRetentionAcks = "receipt-sink-retention-acks"

// retentionAckPostureLines is the member's posture line, given only where it
// is on: that a seal is answered once the sink signs a line under the keys
// retention pins, and how many keys are pinned. No key is named.
func retentionAckPostureLines(cfg *retentionConfig) []postureLine {
	if cfg == nil {
		return nil
	}
	return []postureLine{{protectionRetentionAcks, postureEnforced, fmt.Sprintf(
		"a seal is answered only once the receipt sink acknowledges it with a retention-ack line naming the seal, signed under one of the %d key(s) retention.acknowledgedBy pins; the line is kept in the store until gateway retain removes its session, and checked again there", len(cfg.acknowledgedBy))}}
}

// retentionAcksOf is retention, where the sink's member is on and the
// configuration set it beside; nil otherwise.
func retentionAcksOf(spec *receiptSinkSpec) *retentionConfig {
	if !spec.retentionAcks {
		return nil
	}
	return spec.retention
}
