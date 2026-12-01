# Philosophy of Eclipse SCINTX

This page explains why Eclipse SCINTX (Supply Chain Intelligence Exchange) exists, and how it approaches a fragmented supply-chain security ecosystem. [ARCHITECTURE.md](ARCHITECTURE.md) describes the parts, and [PRINCIPLES.md](PRINCIPLES.md) describes how we build them.

---

## Why SCINTX Exists

Package registries and enterprises need security decisions that stay consistent when they change or add a scanner. Today every registry builds a one-off integration with every security vendor. Each vendor has its own schema, its own verdict vocabulary, its own severity model, and its own webhook format. A finding from one provider cannot be compared with, substituted for, or combined with a finding from another under one policy.

Policy suffers the same way. A finding becomes a decision only when a policy says what it means: deny a critical vulnerability, allow a low one, send a suspicious package to review. Today that policy is rebuilt inside every registry–vendor integration, written against one vendor's fields, and lost when the vendor changes. It cannot be shared, because it only makes sense next to the vendor it was written for.

The cost falls on everyone. Registries rebuild the same integration many times. Vendors support many bespoke ones. Consumers are locked in to whichever provider their registry chose, and that provider's blind spots become theirs. Good policy is written again and again in private instead of once in the open.

SCINTX is a vendor-neutral interchange layer between package registries (and CI or feed bridges) and security providers. A client submits a package once. SCINTX asks the providers that can assess it, normalizes their answers into one common model, and returns decisions and findings that are portable across providers.

Policy is the other half. SCINTX keeps policy separate from assessment: providers report findings, and a policy turns them into a decision. Every answer arrives in one vocabulary, so a policy is written once against that vocabulary and works with any mix of conforming providers. That lets a policy travel. A registry, an enterprise, or a community can publish its policy, and others can adopt it, review it, or layer their own rules on top. Policy engines plug in through the standard's policy decision model, the same way providers plug in through the provider interface. Every decision names the policy and the findings behind it, and a consumer who settles a review shares the final allow or deny back with the gateway.

The goal is to end duplicated registry–vendor integrations, make security verdicts comparable, let registries and enterprises mix and swap conforming providers without lock-in, and let good policy be shared instead of rebuilt.

---

## How We Unify the Ecosystem

**A standard first, with a reference implementation.** SCINTX is an open interchange standard (the submission API, the finding and verdict vocabulary, the provider interface, and the policy decision model) together with a reference gateway that implements it. The gateway proves the standard works. The standard is what lets other implementations interoperate.

**Build on the specifications that already exist.** The ecosystem already has common languages: Package URL to name packages, CVSS to rate severity, the OSV schema to describe advisories. SCINTX does not invent replacements. It implements each specification exactly, once, in shared code, and tests that code against the specification's own test vectors. Everything that enters or leaves SCINTX speaks these languages.

**Isolate every deviation, and make it temporary.** Providers often depart from the specifications they claim to follow. Each adapter bridges those gaps in its own conformance layer, and only there. Every deviation gets a stable ID, a live reproducer, and a suggested upstream fix, so a provider can see exactly where it falls short (see [CONFORMANCE.md](CONFORMANCE.md)). When a provider adopts the specification natively, its rule is deleted and the shared code does not change. Success is a conformance layer that shrinks toward nothing.

**Keep each provider's voice.** SCINTX keeps one report per provider and records exactly what it asked each one. Consumer policy decides what the answers mean. Mixing providers never hides where an answer came from.

**Meet registries where they are.** Registries, CI systems, and feed bridges integrate over plain HTTP: they post a submission and poll or receive the result. SCINTX does not reach into a registry to poll it.
