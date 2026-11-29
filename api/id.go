// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0
package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
)

// idEntropyBytes is the amount of cryptographic randomness in an identifier.
// 128 bits keep the birthday-bound collision risk negligible, also across
// high-volume submission streams.
const idEntropyBytes = 16

// idHexLen is the length of that randomness in hexadecimal: two characters
// for each byte.
const idHexLen = 2 * idEntropyBytes

// submissionIDRe matches the canonical submission identifier format:
// "submission-" followed by idHexLen lowercase hexadecimal characters.
var submissionIDRe = regexp.MustCompile(fmt.Sprintf(`^submission-[0-9a-f]{%d}$`, idHexLen))

// NewID generates a readable, unique identifier with the given prefix.
// For example, NewID("submission") produces "submission-<32 hex chars>".
func NewID(prefix string) string {
	return prefix + "-" + RandHex()
}

// RandHex returns a 32-character (128-bit) cryptographic random hex string.
// It panics if the OS cryptographic random source fails rather than falling
// back to a predictable timestamp (fail-closed).
func RandHex() string {
	b := make([]byte, idEntropyBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand.Read failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// IsValidSubmissionID reports whether id matches the canonical
// "submission-<32 lowercase hex chars>" identifier format.
func IsValidSubmissionID(id string) bool {
	return submissionIDRe.MatchString(id)
}
