# Development Principles of Eclipse SCINTX

This page describes how we build Eclipse SCINTX. [PHILOSOPHY.md](PHILOSOPHY.md) explains why the project exists. Changes are reviewed against these principles.

---

## Design Principles

### Never guess

A security answer that is wrong but looks right is worse than no answer. When SCINTX cannot conform a request or a response to a specification safely, it fails closed and says why. A package is never reported as checked when nothing checked it, and one provider's failure never erases another provider's answer.

### Recover by design

Work survives crashes, restarts, and deploys as part of the normal flow, with no separate recovery service. Every submission reaches a verdict, and nothing is stuck forever. A deploy is routine, so it never costs a submission a try.

### Secure by default

Credentials and internal errors never reach a client or a report. The gateway runs unprivileged in a minimal container. Supply-chain hygiene applies to SCINTX itself: reproducible builds, pinned tools, and a bill of materials for every release.

---

## How We Write the Code

### Prove it against the real thing

A claim about behavior is checked, not assumed.

- Reproduce a bug before fixing it, and fix it where the system first went wrong.
- Test what a user of the code can observe, not its internals.
- Model-check the concurrent parts, and switch off each guard in turn to show that a rule breaks without it.
- Verify claims about providers against the live providers.
- Say what was run, what was not, and what could not be verified.

### Keep it small

- Make the smallest change that solves the problem. Deleting code is better than adding it.
- Choose the data structures first. Put a rule in one type or one function, not in scattered conditions.
- Validate input at the boundary, and trust internal types after that.
- Derive values instead of keeping copies in sync.
- When a requirement changes, shape the code as if it had been there from the start, and remove the old path in the same change.
- Add a guard, retry, or fallback only for a state that can really happen. Otherwise it hides a bug.

### The code is the source of truth

Specific logic lives in the code, in one place. Documentation explains purpose, concepts, and the boundaries between parts. It does not restate rules the code already holds, because a copy drifts.

A comment says why: a specification clause, a provider quirk, a security reason, a trade-off. It describes the code as it is now. History belongs in commit messages and the changelog. If code needs a comment to be understood, change the code instead. A stale comment is a bug.

### Plain words

Write for a reader who was not there. Use plain words and short sentences, and lead with the result. This holds for code, comments, documentation, and error messages alike.
