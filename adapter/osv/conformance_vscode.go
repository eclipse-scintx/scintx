// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file holds the VS Code / Open VSX conformance rules for OSV.dev
// (OSV-1 and OSV-2 in docs/CONFORMANCE.md) (#96).
//
// OSV.dev deviates from the canonical pkg:vscode-extension PURL specification
// in three ways:
//  1. OSV omits package.purl on all VSCode and VSCode:https://open-vsx.org
//     records, so PURL queries always return 0 findings (OSV-1).
//  2. OSV joins "<publisher>.<name>" with a dot in package.name instead of
//     using the PURL spec's "<publisher>/<name>" namespace/name layout (OSV-1).
//  3. OSV matches package.name case-sensitively across a mix of mixed-case and
//     lowercase advisory records (OSV-2).

const (
	// vscodeEcosystem is the default OSV ecosystem string for VS Code extensions
	// (Microsoft Visual Studio Marketplace) when repository_url is omitted (#96).
	vscodeEcosystem = "VSCode"
	// openVSXHost is the canonical hostname of the Eclipse Open VSX Registry.
	openVSXHost = "open-vsx.org"
	// openVSXOSVEcosystem is the OSV ecosystem string for Open VSX extensions.
	openVSXOSVEcosystem = "VSCode:https://open-vsx.org"
)

// buildVSCodeFallbacks builds the OSV ecosystem+name+version queries for a
// canonical pkg:vscode-extension PURL using the decoded components from
// adapter.CanonicalPURL (#96).
func buildVSCodeFallbacks(cp adapter.CanonicalPURL) []QueryRequest {
	pub := cp.Namespace()
	name := cp.Name()
	if pub == "" || name == "" || strings.Contains(pub, "/") {
		return nil
	}
	eco, err := resolveVSCodeOSVEcosystem(cp)
	if err != nil {
		return nil
	}
	// The canonical publisher and name are lowercase, because the PURL type
	// is not case sensitive. OSV matches case sensitively, and its records
	// use both lowercase and mixed case (OSV-2). So two spellings are tried:
	// first the one the client wrote, then the canonical lowercase one.
	//
	// The canonical form used to keep the client's case. That was a
	// deviation from the specification. The client's spelling now comes
	// from the Submitted* fields instead.
	lower := pub + "." + name
	ver := cp.Version()
	var out []QueryRequest
	if subPub, subName := cp.SubmittedFullName(); subPub != "" && subName != "" {
		if submitted := subPub + "." + subName; submitted != lower {
			out = append(out, QueryRequest{Package: &PackageQuery{Ecosystem: eco, Name: submitted}, Version: ver})
		}
	}
	return append(out, QueryRequest{Package: &PackageQuery{Ecosystem: eco, Name: lower}, Version: ver})
}

// validateVSCodeRepository verifies that a pkg:vscode-extension PURL targets
// a registry indexed by OSV.dev (Microsoft Visual Studio Marketplace or
// Eclipse Open VSX), failing closed with ErrUnsupportedInput otherwise (#96).
func validateVSCodeRepository(cp adapter.CanonicalPURL) error {
	if cp.Ecosystem() != adapter.EcosystemVSCodeExtension {
		return nil
	}
	_, err := resolveVSCodeOSVEcosystem(cp)
	return err
}

func resolveVSCodeOSVEcosystem(cp adapter.CanonicalPURL) (string, error) {
	repoURL := cp.Qualifier(adapter.PURLQualifierRepositoryURL)
	if repoURL == "" {
		return vscodeEcosystem, nil
	}
	host, ok := adapter.ParseRegistryURLHost(repoURL, true)
	if !ok {
		return "", &adapter.AdapterError{
			Code:    adapter.ErrUnsupportedInput,
			Message: "osv adapter requires a valid http(s) repository_url on vscode-extension PURLs",
		}
	}
	switch {
	case adapter.IsDefaultRegistryURL(adapter.EcosystemVSCodeExtension, repoURL):
		return vscodeEcosystem, nil
	case host == openVSXHost:
		return openVSXOSVEcosystem, nil
	default:
		return "", &adapter.AdapterError{
			Code:    adapter.ErrUnsupportedInput,
			Message: "osv adapter only supports Visual Studio Marketplace and Open VSX for vscode-extension PURLs",
		}
	}
}
