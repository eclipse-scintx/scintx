// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api_test

// upstreamVectorErrors lists the official vectors that cannot pass because
// the vector itself is wrong. Each one contradicts the specification text,
// the type definition, or another official vector for the same input. None
// of them is a place where SCINTX chose to differ.
//
// The key is "<file> <test_type> <input>". The test fails when an entry no
// longer matches a vector, so this list cannot go stale without notice.
//
// It is in its own file so that purl_spec_conformance_test.go stays short.
var upstreamVectorErrors = map[string]string{
	// The same input has two vectors. This "parse" vector wants an error
	// because the key is not lowercase. The "validate" vector wants the key
	// lowercased. Clause 5.6.6 and "How to parse" say to lowercase the key,
	// so SCINTX passes the "validate" vector.
	//
	// More exactly: clause 5.6.6 says a key is made of lowercase letters,
	// and "How to parse a PURL" says "the key is the lowercase left side".
	// So a parser lowercases the key. One parser cannot both refuse this
	// input and normalize it, and the two vectors ask for exactly that.
	`types/gem-test.json parse "pkg:gem/jruby-launcher@1.1.2?Platform=java"`:                   "contradicts the validate vector for the same input and clause 5.6.6",
	`types/rpm-test.json parse "pkg:Rpm/fedora/curl@7.50.3-1.fc25?Arch=i386&Distro=fedora-25"`: "contradicts the validate vector for the same input and clause 5.6.6",
	// The git definition marks namespace and name as case sensitive. This
	// vector (group "recommended") wants them lowercased. Git paths are
	// case sensitive on many hosts, so the definition is the safe reading.
	`types/git-test.json validate "pkg:git/github/Package-url/purl-Spec@244fd47e07d1004f0aed9c"`: "contradicts case_sensitive: true in git-definition.json",
	// A data entry mistake upstream: the text of the "expected_message"
	// field was also put in the "subpath" field. The input has no subpath.
	// The "validate" vector for the same input is correct and passes.
	`types/pypi-test.json parse "pkg:pypi/My.PyPI_.--._Package@1.11.1.dev1"`: "expected subpath holds a message text that is not in the input",
	`types/pypi-test.json build {"type": "pypi", "namespace": null, "name": "My.PyPI_.--._Package", "version": "1.11.1.dev1", "qualifiers": null, "subpath": "Applied normalization_rules to convert input string to valid form."}`: "input subpath holds a message text that the expected output does not have",
}
