# AgentNet: one-page design, results, limits and AI log

## Design in one paragraph
Identity is a key pair per agent; the **owner signs the profile** (skills claimed, owner, permissions) and the agent
countersigns and proves key possession at registration. Every message is a signed envelope (sender, recipient,
timestamp, one-time nonce). **Discovery** ranks agents by 90% *earned, verified trust* and only 10% *claimed skill*,
so claims cannot buy rank. Three agents (Analyst, Writer, Verifier) complete a real, **independently checkable**
task: the Verifier recomputes the numbers from raw data. Reputation is a per-skill Beta posterior scored by its lower
confidence bound (newcomers start low; failure costs 4x what success earns; evidence decays). Every action is written
to a **hash-chained audit log with the reason**; humans can read it, stop one agent or the whole network, and
quarantine or release agents.

## Human control room (web dashboard)
`agentnet serve` opens a local dashboard: every agent with owner, permissions and trust earned per skill (versus what it
claims), a live activity feed with the reason for each decision, per-agent Stop/Resume, a network kill switch, quarantine
release, a tamper test for the audit log, a team-task view (discovery tables, signed message flow, verdict, reputation
changes) and an attack lab that runs each attack live. "Play full demo" runs it all with on-screen captions. The server is a
dependency-free C++ socket server, loopback-only, with a CSRF header guard and a strict CSP.

## Why it is hard to cheat
Evidence only comes from **network-signed receipts** of tasks that really ran. Its weight is the **requester's
credibility** (humans = 1; an agent's credibility is its own earned trust, so fresh accounts count about 0), cut
again for repeat pairs, and zero for same-owner dealings. Peer reviews must reference a receipt both parties were in,
and count at most 25% of an outcome. Rings of accounts that deal only with one subject are flagged and the subject
quarantined. The network also sends **disguised canary tasks** with known answers.

## Attack results (all runnable; numbers from `./build/agentnet attack <name>`)
| Attack | What the bad agent tried | Network response | Bad agent's reputation |
|---|---|---|---|
| Impersonation (Mallory) | forged sender; replay now and 17 min later; tampering in transit; stolen certificate; two clone registrations | **7/7 blocked** (signature, nonce, freshness, proof-of-possession, owner-name binding, unique names) | 0.21 -> 0.06 (the one attributable attempt earned a conduct strike). Atlas unchanged |
| Fake reviews (Vex) | 5 sybil accounts: reviews with no task; self-signed receipts; then 15 genuine trivial tasks + 15 five-star reviews | first two **5/5 rejected**; the genuine ones accepted but worth ~0 (avg weight 0.014 / 0.003); ring flagged and Vex quarantined | 0.21 -> **0.28** (a small gain, reported honestly). Five human-verified tasks would give an honest agent 0.73 |
| Bad work (Grift) | builds trust with 9 honest tasks, becomes top-ranked, then returns numbers inflated 17% | Verifier recomputed and FAILED it; delivery withheld; task re-run with the next agent and delivered correctly; canary also failed her | 0.83 -> 0.41, quarantined |

## Where it is NOT airtight (honest failures)
- **Bad work is detected, not prevented.** A trusted-looking agent gets one shot and wastes a Writer and Verifier run.
- **Fake reviews did gain a little (+0.07).** The defence depends on fresh accounts having ~0 credibility. A patient
  attacker whose accounts first earn real, human-verified credibility could inflate more; a ring that also trades with
  honest agents to look normal would need graph-based detection (not built).
- **A stolen private key defeats signatures.** Key revocation and short-lived keys are not built.
- **Detection needs checkable work.** Open-ended tasks have no ground truth (would need redundancy or human review).
- The audit rate is 100% for clarity; a real deployment would sample.
- Anonymous clone registrations cannot be tied to the attacker, so they cost her no reputation (they simply fail).

## What I left out, and why
Real blockchain (adds weight, proves nothing the signed log does not); real money/payments (forbidden by rules);
network-level DDoS defence (not what this tests); LLM-judged open-ended quality (not reproducible offline; the mock
agents keep every run deterministic); a heavyweight web stack (the dashboard is one embedded HTML file served by a tiny C++ server).

## Bonus (our own idea)
**Canary tasks + per-skill trust.** Idea source: restaurant mystery shoppers and honeypot accounts in security. The
network sends known-answer tasks from an ordinary-looking customer account; agents cannot tell them from real work, so
lazy or dishonest behaviour shows up. Trust is kept per skill, so a good analyst earns nothing as a writer until proven
(Atlas claims report-writing 0.90 but ranks 0.28 there against Quill's 0.88).

## AI log
Tool: Claude (used to plan, write and test the C++ code in this repo).
**Used for:** architecture, writing all source and tests, the demo script, these documents.
**What it got wrong, and what changed** (real events during the build):
1. *Key derivation hole.* Agent keys were first seeded from only owner name + agent name, so an impostor using the
   same names would have regenerated the real agent's key and passed every check. Caught before the attacks were
   written; the seed is now bound to the owner's public key.
2. *Wrong test.* A test asserted the victim's trust was exactly unchanged after the impersonation attack; it failed
   because the simulated clock advanced 17 minutes and trust decays by design. The test was wrong, not the system;
   changed to a tolerance.
3. *Fragile attack setup.* The bad-work attack relied on the bad agent narrowly outranking Atlas (0.81 vs 0.81, a
   rounding-level tie). Increased the honest warm-up from 7 to 9 tasks so the result is not luck.
4. *Over-optimistic framing.* The first version reported the fake-review attack as plain "NO". The real numbers show a
   small gain (+0.07), so the verdict wording and limits now say so.
5. *Unreadable output.* Wide tables wrapped badly in a recorded terminal; added word-wrapping.
6. *UI covered its own controls.* The first dashboard showed notifications on top of the Stop/Verify buttons. An automated
   browser click test failed on it; notifications moved to the bottom-right.
7. *Caption hid results.* In the auto-play demo the page could not scroll to an attack card until its results had
   rendered, so the caption bar covered the table. Found from headless-browser screenshots; the page now re-scrolls after each action.
**Rejected:** a blockchain ledger, an LLM-judged task, an external web framework (the dashboard is plain C++ + one HTML file), and per-message reputation penalties for forged
messages (the network cannot attribute a forged envelope to anyone without authenticated sessions).
**To add before submitting:** your own entries (what you asked AI, what you changed after reading its output).
