// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import "github.com/eclipse-scintx/scintx/adapter"

// validateAndMapPURL returns the canonical PURL and the OSS Index coordinate
// for rawPURL, the same way Evaluate derives them.
func validateAndMapPURL(rawPURL string) (canonicalPURL, queryCoord string, err error) {
	cp, err := adapter.ParseVersionedPURL(AdapterSlug, rawPURL, supportedPURLTypes)
	if err != nil {
		return "", "", err
	}
	coord, err := adaptPURL(cp)
	if err != nil {
		return "", "", err
	}
	return cp.String, coord, nil
}
