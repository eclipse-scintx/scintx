// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import "fmt"

// CheckQualifiers enforces the shared "never guess" rule for PURL qualifiers
// on behalf of one provider (#96).
//
// A qualifier is part of the package identity. If a provider ignores a
// qualifier, it answers for a different package than the client asked about.
// So every qualifier of cp must fall into one of three groups:
//
//  1. It only selects a file or build of the same release
//     (IsArtifactSelectionQualifier). Safe to drop.
//  2. It is a repository_url that names the default public registry of the
//     ecosystem (IsDefaultRegistryURL). Safe to drop: that is the registry
//     the provider covers anyway.
//  3. The provider really honours it. honoured reports that. It may be nil.
//
// Any other qualifier fails closed with ErrUnsupportedInput.
//
// This logic used to live only in the OSS Index adapter. OSV.dev ignores
// unknown qualifiers in the same way (it returned public npm findings for a
// PURL that named a private registry), so the rule is shared now.
func CheckQualifiers(providerSlug string, cp CanonicalPURL, honoured func(key string) bool) error {
	eco := cp.Ecosystem()
	for key, value := range cp.DecodedQualifiers() {
		switch {
		case IsArtifactSelectionQualifier(key):
			continue
		case honoured != nil && honoured(key):
			continue
		case key == PURLQualifierRepositoryURL && IsDefaultRegistryURL(eco, value):
			continue
		case key == PURLQualifierRepositoryURL:
			return &AdapterError{
				Code: ErrUnsupportedInput,
				Message: fmt.Sprintf(
					"%s adapter cannot evaluate %s packages from registry %q: it only covers the default registry",
					providerSlug, eco, value,
				),
			}
		default:
			return &AdapterError{
				Code: ErrUnsupportedInput,
				Message: fmt.Sprintf(
					"%s adapter cannot evaluate a PURL with the %q qualifier: it may identify a different package or version",
					providerSlug, key,
				),
			}
		}
	}
	return nil
}
