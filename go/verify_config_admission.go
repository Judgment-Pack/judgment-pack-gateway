package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
)

// This command checks one receipt's signature with its signing key pinned
// directly and opens its configuration commitment. Registry reachability,
// session chains and retained artifacts remain gateway verify's job.
func cmdVerifyConfigAdmission(args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("verify-config-admission", flag.ContinueOnError)
	f.SetOutput(stderr)
	receiptPath := f.String("receipt", "", "signed acquisition receipt")
	openingPath := f.String("opening", "", "operator's private opening")
	keyText := f.String("public-key", "", "receipt signing public key in lowercase hex")
	algText := f.String("public-key-alg", "", "ES256 for a P-256 key")
	configPath := f.String("config", "", "optional exact configuration file")
	if f.Parse(args) != nil {
		return 2
	}
	if f.NArg() != 0 || *receiptPath == "" || *openingPath == "" || *keyText == "" || (*algText != "" && *algText != algES256) {
		fmt.Fprintln(stderr, "usage: gateway verify-config-admission --receipt FILE --opening FILE --public-key HEX [--public-key-alg ES256] [--config FILE]")
		return 2
	}
	key := decodeKeyHex(*algText, *keyText)
	if key == nil || !keySoundFor(*algText, key) {
		fmt.Fprintln(stderr, "verify-config-admission: invalid signing public key")
		return 2
	}
	read := func(path string) (*vObject, error) {
		data, err := readBounded(path, 16<<20)
		if err != nil {
			return nil, err
		}
		v, err := parseJSON(data)
		if err != nil {
			return nil, err
		}
		o, ok := v.(*vObject)
		if !ok {
			return nil, fmt.Errorf("input is not an object")
		}
		// Canonicalization also refuses duplicate names and out-of-domain values.
		if _, err := canonText(data); err != nil {
			return nil, err
		}
		return o, nil
	}
	receipt, err := read(*receiptPath)
	if err != nil {
		fmt.Fprintln(stderr, "verify-config-admission: receipt:", err)
		return 2
	}
	opening, err := read(*openingPath)
	if err != nil {
		fmt.Fprintln(stderr, "verify-config-admission: opening:", err)
		return 2
	}
	status := "ok"
	r, err := receiptFrom(receipt)
	if err != nil || r.version != receiptVersion3 {
		status = "malformed"
	} else if alg, _ := recordAlg(receipt, "alg"); r.keyID != keyIDFor(key) || alg != *algText {
		status = "key-mismatch"
	} else if signature, _ := hex.DecodeString(r.signature); !verifyByAlgorithm(*algText, heldKey{alg: *algText, key: key}, r.signingInput(), signature) {
		status = "signature-mismatch"
	} else if !checkConfigAdmissionOpening(receipt, opening) {
		status = "opening-mismatch"
	}
	if *configPath != "" {
		data, err := readBounded(*configPath, 16<<20)
		if err != nil {
			fmt.Fprintln(stderr, "verify-config-admission: config:", err)
			return 2
		}
		digest, _ := memberString(opening, "configDigest")
		if status == "ok" && digest != "sha256:"+digestOfBytes(data) {
			status = "config-mismatch"
		}
	}
	if err := json.NewEncoder(stdout).Encode(map[string]any{"ok": status == "ok", "status": status}); err != nil {
		fmt.Fprintln(stderr, "verify-config-admission:", err)
		return 2
	}
	if status != "ok" {
		return 1
	}
	return 0
}
