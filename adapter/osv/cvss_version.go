// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import "strings"

// Values of SeverityEntry.Type that hold a CVSS vector. The type names the
// major version only.
const (
	severityTypeCVSSV2 = "CVSS_V2"
	severityTypeCVSSV3 = "CVSS_V3"
	severityTypeCVSSV4 = "CVSS_V4"
)

// cvssV30VectorPrefix starts a CVSS v3.0 vector string. Only this prefix
// tells a v3.0 entry from a v3.1 entry.
const cvssV30VectorPrefix = "CVSS:3.0/"

// The CVSS versions of a severity entry. A newer version has a higher value,
// so the newest entry of a record can be picked by comparison. notCVSS is an
// entry that holds no CVSS vector, such as the "Ubuntu" type.
const (
	notCVSS = 0
	cvssV20 = 20
	cvssV30 = 30
	cvssV31 = 31
	cvssV40 = 40
)

// cvssVersion returns the CVSS version of a severity entry, or notCVSS.
func cvssVersion(entry SeverityEntry) int {
	switch entry.Type {
	case severityTypeCVSSV4:
		return cvssV40
	case severityTypeCVSSV3:
		if strings.HasPrefix(strings.TrimSpace(entry.Score), cvssV30VectorPrefix) {
			return cvssV30
		}
		return cvssV31
	case severityTypeCVSSV2:
		return cvssV20
	default:
		return notCVSS
	}
}
