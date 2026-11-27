# HashBound idea plan

Research snapshot: 2026-11-27 · Owner review before implementation

## Summary

Build a small, self-hosted approval verifier for one consequential action: sending an agent-drafted support reply. A reviewer sees the exact outgoing reply and recipient, the executor accepts only that approved action, and an export lets a teammate verify the approval-to-execution evidence. Keep the hackathon demo, but do not market it as a production security boundary.

## Current state

- The clean, non-shallow `main` checkout at `c9f823f` matches the remote default head. Full history has three commits: initial commit `d486cec`, Agent Rush prototype `dc0f077`, and README notes on decimal hashing, AISVS, and audit limitations `c9f823f` (all 2026-11-08). MIT licensed. The README is the existing spec, research note and roadmap; there was no committed `docs/`, `AGENTS.md`, separate spec, or plan.
- Python 3.12 / stdlib. `app.py` is a single-operator HTTP demo with a record-only outbox. `hashbound.py` implements the hash-bound queue, approval and executor checks, TTL/replay logic, field diff and hash-chain verifier. `decision_layer.py` contains the prior baseline; `vultr_inference.py` provides optional screening that falls back to the queue on failure. `sandbox.py` runs a subprocess with an empty environment, a timeout and truncated output; Docker packages the app. This checkout does not provision a fresh container per action. The executor is a separate class, not a separate deployable trust boundary.
- The web app does not authenticate separate principals, pass explicit identities or require the core's one-time token at its execute endpoint. The default queue and receipts are process-local (the core can optionally append JSONL). The suite exercises core behaviors, not a production identity, concurrency, or containment guarantee. The local hash chain alone cannot establish completeness against truncation, forks or a fully rewritten history.
- Quick local checks: `python3 -m unittest discover -v` → 51 tests, `OK` (0.650s, Python 3.12.16); `python3 probes.py` → `PROBE SCOREBOARD: 7/7 PASS`; `docker build -t hashbound-idea-plan-check .` → image built. No live inference, public deployment, browser visuals or production containment checks were performed.

## Research findings

**Problem and first users.** A yes/no gate can stop an action, but consent is insufficient if the actual destination or parameters at the side-effect boundary differ from the preview. The [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) recommends human approval for high-impact actions, least privilege and guarded tool execution. The [published AISVS v1.01 chapter](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls) distinguishes canonical, complete previews (9.2.2) from cryptographic binding and a single-use nonce (9.2.8). The [research appendix](https://github.com/OWASP/AISVS/blob/main/1.0/research/chapters/C09-Orchestration-and-Agents/C09-02-High-Impact-Action-Approval.md) discusses hash-and-recheck under 9.2.2, as does the README; use the published IDs going forward and make no compliance claim. Start with support automation engineers who already stage agent-drafted replies for reviewers. The support lead is the approver; the person asked to investigate what was sent is the evidence consumer. The pain, urgency and willingness to pay are hypotheses, not validated demand.

| Alternative | What it already solves | Implication for HashBound |
|---|---|---|
| [LangChain HITL](https://docs.langchain.com/oss/python/langchain/human-in-the-loop), [LangGraph interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts), [OpenAI Agents SDK HITL](https://openai.github.io/openai-agents-python/human_in_the_loop/) | Framework-native pause/resume, tool-scoped decisions, and persistence via checkpointers or saved run state. LangChain can support edits as a review decision. | Don't rebuild orchestration or compete on a queue. Test support teams' existing review workflow first; demonstrate a separate consumer-side verifier and reapproval for edited payloads. |
| [Microsoft Agent Governance Toolkit ADR 0030](https://microsoft.github.io/agent-governance-toolkit/adr/0030-action-bound-approval-protocol/) | Specifies exact-request binding, verified approver identity, expiry, one-time use and execution-time checks. | Cryptographic binding is not a differentiator on its own. Compare available implementation before committing to a custom protocol. |
| [Anlyon](https://anlyon.com/compare/human-in-the-loop-approval-tools), [withHuman](https://withhuman.ai/pricing), [Arcade](https://www.arcade.dev/product/) | Anlyon says it holds, approves and executes the exact request and records the result; withHuman offers hosted approval workflows; Arcade brokers delegated OAuth and injects credentials at execution. Product claims were not tested. | The proposed advantage to test is a narrow, self-hosted verifier plus portable receipts and a setup a small support team can own. If a hosted service or upstream project satisfies the same need, don't rebuild it. |

**Pricing and deployment.** Existing approvals are inexpensive to try: [withHuman](https://withhuman.ai/pricing) lists a free hosted tier and Scale at $20/user/month; [LangSmith](https://www.langchain.com/pricing) lists Developer at $0 and Plus at $39/seat/month, with separately metered usage. These are reference points, not like-for-like quotes. Keep the OSS pilot unmetered; test interest in a paid managed pilot only after users demonstrate value. [Vultr](https://www.vultr.com/pricing/) lists a $5/month 1 GB Cloud Compute configuration as a floor, not a sizing or total-cost estimate; deployment, backups, independent checkpoint storage and optional inference would be separate. M1 runs locally without inference. A later browser approval UI needs HTTPS and authenticated sessions; [WebAuthn](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API) requires a secure context and a correctly configured relying party. Server-side step-up assertions are not themselves portable signatures over the action. No Android app or Google Play distribution is proposed.

**Hackathon provenance and rules.** Mission Winning has a [published HashBound entry](https://lablab.build/ai-hackathons/vultr-hackathon/mission-winning/hashbound-tamper-proof-agent-approvals) for Challenge 1, **Blast Radius Zero**. The [lablab recap/rules](https://lablab.build/ai-hackathons/vultr-hackathon) and [Vultr event page](https://community.vultr.com/e/vultr-agent-rush-hackathon) show the Nov 3–8 online build and that the event has ended. Challenge 1 called for real multi-step execution in isolated Vultr sandboxes, verifiable outputs, a Vultr VM backend, and Vultr Serverless Inference for agent model calls. Deliverables included a public repo/setup, deployed public demo, architecture/use-case explanation, and a video with a containment moment; lablab submission was required for judging. The $200 participant credit was event-specific. The entry and this repo establish provenance, not proof of deployment, verified per-task isolation, or judging compliance. Preserve the demo as a historical artifact; don't let expired event requirements drive the pilot.

## Reuse candidates

Verified against GitHub repository pages and LICENSE files on 2026-11-27. Activity means latest default-branch commit from GitHub's commits feed. Listed licenses are permissive; no copyleft dependency is proposed.

| GitHub repository | License | Stars | Last activity (UTC) | Exactly how to use it |
|---|---|---:|---|---|
| [trailofbits/rfc8785.py](https://github.com/trailofbits/rfc8785.py) | Apache-2.0 | 14 | 2026-11-11 | M1: use its dependency-free serializer for a versioned request envelope and verifier fixtures; validate the schema before hashing, preserve decimal-valued fields as strings where applicable, and do not reinterpret existing demo hashes as JCS. |
| [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph) | MIT | 45,514 | 2026-11-25 | M1: reuse interrupt/resume for a thin sample integration that proposes a mock support reply and polls/resumes from the result; HashBound, not graph state, decides what the sink can execute. No LangGraph dependency in the verifier. |
| [microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit) | MIT | 6,618 | 2026-11-24 | M1 discovery: compare ADR 0030's versioned binding and claim semantics with the shipped Python approval coordinator, if available; reuse compatible components or pivot to an upstream integration if they already cover the need. No full toolkit dependency without validating that fit. |
| [duo-labs/py_webauthn](https://github.com/duo-labs/py_webauthn) | BSD-3-Clause | 1,078 | 2026-10-08 | M2 only: use server-side registration and authentication verification for passkey step-up; bind the one-time server challenge to the pending action and authenticated approver, then issue a separate signed approval envelope. |

## Options considered

| Direction | Upside | Trade-off | Decision |
|---|---|---|---|
| Keep current direction: continue the Vultr containment demo | Easy to show; keeps all existing demo assets visible. | Another isolated runtime is a much larger scope; the hackathon is over and the demo does not establish product demand. | Preserve, do not expand now. |
| Narrow to a self-hosted verifier and a single support-reply integration | Uses the strongest existing behavior and yields a testable outcome for an engineer and reviewer. | Must prove integration friction, evidence value and credential isolation beyond a framework-native pause. | **Pick for one gated pilot.** |
| Build a hosted, multi-tenant approval control plane | Bigger eventual use cases and a managed business model. | Identity, secrets, integrations, isolation, operations and existing competition multiply scope. | Defer until demand and trust controls are validated. |
| Contribute the verifier/evidence workflow upstream instead of owning a product | Avoids duplicating a governance stack and uses an existing distribution channel. | Upstream scope and roadmap may not fit the lightweight pilot. | Prefer if a toolkit already meets the pilot requirements or design partners want that ecosystem. |

## Final idea

**HashBound: exact-action approvals for outbound support replies.** An agent proposes one structured `send_support_reply` request; a distinct reviewer sees the exact destination and body and accepts, rejects, or sends a change back as a new proposal. An executor that owns the sink credential verifies the approval against the final effective request, claims it once, and records the outcome. The engineer can export a portable receipt package and check it without the agent framework. At pilot scope an export verifies consistency with a separately held checkpoint, not completeness of all history or the provider's claim of delivery.

The first integration uses synthetic data and a mock sink; there is no generic tool gateway, real email, production PII, arbitrary code or browser execution, Slack/Teams, multi-tenancy, quorum or classifier auto-approval in M1. Retain existing demo behavior. Describe the pilot as **tamper-evident**, not tamper-proof.

## Milestones

### Milestone 1 — Validate the wedge and demonstrate a safe local loop

Time-box to two weeks after owner approval: first interview two support automation teams and check the Microsoft toolkit fit; continue to prototyping only if at least one team identifies a concrete review/evidence gap and agrees to try a synthetic workflow. Then specify one versioned payload and build a local, single-tenant reference path: LangGraph adapter → proposal/approval state → separate executor and mock sink → export and verifier. Use synthetic fixtures, authenticated test identities mapped to proposer/reviewer roles, and transactional local state (e.g. Python's SQLite) for the approval claim. Produce a runbook with non-goals and known failure modes.

**Acceptance criteria**

1. Record two interviews and one agreed pilot workflow, with the current approval mechanism, one concrete evidence or verification gap, and the outcome of the upstream-fit check. If nobody agrees to try it, stop before building the slice.
2. From a clean checkout, a teammate follows the runbook and completes propose → review → approve → execute → verify using local test identities and a mock sink, with no external credentials, network inference, or live side effects. The preview shows the complete effective destination, tool, and reply text; a reviewer edit requires a new approval. The proposer cannot approve their own proposal or invoke the sink directly.
3. Automated tests demonstrate that changed destinations or bodies, expired or missing approvals, same-identity approval, and reused approvals are rejected with a reason and zero additional sink effects. Two concurrent attempts and a restart after a claim cannot create a second mock sink effect. If the worker stops with an uncertain outcome, show it as unresolved rather than silently retrying.
4. Export the approved synthetic payload and its digest, approval identity/decision/time, executor-observed request digest and status, and receipt chain positions. A standalone command checks that the payload and executor digest match the approval and verifies the included receipts against a separately retained trusted head. A modified entry or truncated/divergent chain fails relative to that head; without a head, report a consistency check only.
5. Have the design partner try a normal and a blocked flow. Record setup time (target: 30 minutes or less for the reference path), whether they can independently answer “what was approved and what ran?”, and whether they prefer this to adding checks in their existing framework. Proceed only if they opt into a controlled next test.

### Milestone 2 — Prove the real trust boundary

With a partner, add real identity integration, passkey step-up if required, signed short-lived approval envelopes with pinned verification keys/rotation, durable independently retained checkpoints, and a provider test-tenant adapter whose credentials the agent cannot reach. Verify destination/side effects and use provider idempotency or reconciliation before any live pilot. Review privacy, secrets, retention, failure recovery and threat model.

### Milestone 3 — Decide whether to operate it

Measure review latency, reviewer friction, integration time, blocked mismatches, receipt usefulness and support cost with design partners. Only then decide whether to offer managed hosting, add a second adapter, move the workflow into an upstream project, or freeze the repo.

## Risks

- **Adoption and overlap:** framework-native approval may be enough; direct competitors and Microsoft already address bound execution. Go/no-go is a partner's measured evidence gap and willingness to adopt, not theoretical security merit.
- **Bypass and misleading consent:** no gate can constrain an agent with direct provider credentials or out-of-band access. Bind the final effective action, not just model text; isolate keys in the executor, treat reply content as untrusted, and ensure visible review matches what the executor will submit.
- **Replay, interruption and uncertain outcomes:** a local transactional claim cannot make an external provider execute exactly once. Reconcile uncertain results and use provider idempotency before live sends. A trusted checkpoint detects divergence only relative to the history it covers.
- **Privacy and overstated assurance:** raw support messages, receipts and tamper diffs can expose PII or secrets. Keep pilot fixtures synthetic; agree on access, retention and redaction before real traffic. A hash is not evidence that a message is true, a receipt is not provider delivery proof, and app container packaging is not per-task containment.
- **Interoperability:** the prototype's sorted Python JSON is not a cross-language canonicalization contract. Version the new schema, reject ambiguous values before signing, and use shared fixtures for exact digest and preview behavior.

## Open decisions for the owner

1. Can Mission Winning recruit two support-automation teams and name one likely pilot owner?
2. Which support stack and provider test tenant should the first real adapter target?
3. Should the intended deployment stay self-hosted, or may we validate a managed pilot later?
4. Who owns identity integration, evidence retention and independent checkpoints before any real traffic?
5. If an upstream toolkit meets the pilot needs, should we contribute there instead of growing HashBound?

## Recommendation

**Build**, subject to owner approval, and fund only the time-boxed M1. Preserve the hackathon demo and keep all first-milestone sends synthetic. Pause if no design partner signs up or finds the evidence useful. Prefer upstream integration over a new standalone control plane if it delivers the same workflow and verifiable evidence.
