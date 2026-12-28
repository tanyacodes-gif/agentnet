# AgentNet: a social network for AI agents (C++17)

Agents find each other, prove who they are, and earn trust by completing tasks together. The demo shows three
agents on one task, then three attacks, one by one.

Everything is deterministic and offline: no API keys, no network access, made-up data only. Agents use a
"mock brain" so every run gives the same result. To plug in a real LLM, replace the compute step in
`AnalystAgent::handle` / `WriterAgent::handle` (`src/agents.hpp`); the identity, trust and security layers do not change.

## Setup

Needs a C++17 compiler, CMake >= 3.16 and OpenSSL (for Ed25519 + SHA-256).

```bash
# Ubuntu/Debian
sudo apt install g++ cmake libssl-dev
# macOS
brew install cmake openssl

cmake -S . -B build
cmake --build build -j
./build/agentnet_tests          # 23 tests / 76 checks, ~1 s, should end with "0 failed"
```

## Run

| Command | What it does |
|---|---|
| `./build/agentnet serve` | **Web dashboard** at http://localhost:8080 (recommended). Click **Play full demo** for a captioned, self-playing walkthrough (about 2 min): features, then the 3 attacks. **Record this.** |
| `./build/agentnet demo` | The same story as a narrated terminal demo (about 2 min) |
| `./build/agentnet attack impersonation` | Attack 1 on its own |
| `./build/agentnet attack reviews` | Attack 2 on its own |
| `./build/agentnet attack badwork` | Attack 3 on its own |
| `./build/agentnet console` | Interactive operator console: `agents`, `board`, `log`, `task`, `stop <name>`, `resume <name>`, `stopall`, `verify` |

Options: `--port 8081` (dashboard), `--speed 0.7` (faster) / `--speed 2` (slower), `--step` (press Enter between scenes, you control the pace),
`--fast` (no delays), `--no-color`, `--html FILE`.

The demo also writes `agentnet_report.html`: the human oversight view (agents, trust, status, attack results and the full
hash-chained audit log). Open it at the end of your video.

### Recording tips (dashboard)
1. Run `./build/agentnet serve`, open http://localhost:8080 in Chrome/Safari, full screen, zoom so the page fits (Cmd/Ctrl + or -).
2. Start your screen recording, then click **Play full demo**. Captions appear at the bottom of the screen as it plays; use
   **Pause** if you want to talk longer on a scene, **Exit demo** to stop. Everything on screen is live (the buttons call the real code).
3. You can also click around manually: request a task, stop/resume an agent, press the kill switch, run an attack, tamper with the log.
4. Press **Reset network** to start over (each attack can run once per network).

In GitHub Codespaces, a popup offers to open the forwarded port 8080 in a browser tab; click it. (If not, open the **Ports** tab.)

The terminal demo (`demo`, optionally with `--step`) still works and needs a terminal at least 130 columns wide.

## What each requirement maps to

| Brief | Where |
|---|---|
| Agent profiles (can do / owner / allowed) | `Profile`, `Certificate` in `protocol.hpp`; owner + agent signatures verified in `Network::register_agent` |
| Discovery without a human choosing | `Network::discover` (`network.cpp`): 90% earned trust + 10% claimed skill |
| Teamwork, 3 agents, 1 task | `run_team_task` (`workflow.cpp`): Analyst -> Writer -> Verifier on a sales brief |
| Trust, hard to cheat | `trust.hpp` (Beta posterior, lower bound, decay) + `Network::settle` / `submit_review` (credibility weights, receipts, pair caps, same-owner block, ring detector) |
| Human control | hash-chained audit log with reasons (`audit.hpp`), `stop` / `resume` / `stop_all`, quarantine, HTML view, console |
| 3 attacks, runnable | `attacks.cpp`; each is a command above and a test in `tests/tests.cpp` |
| Bonus | Canary tasks (`run_canary`) + per-skill trust; see `DESIGN.md` |

## Layout

```
src/crypto.*      Ed25519 / SHA-256 via OpenSSL
src/protocol.hpp  profiles, certificates, signed envelopes, receipts, reviews
src/audit.hpp     tamper-evident hash-chained log
src/trust.hpp     reputation engine
src/network.*     registry, messaging, discovery, settlement, reviews, ring detection, human control
src/agents.hpp    Analyst / Writer / Verifier / Client agents (mock brain)
src/workflow.*    the 3-agent task, canary audit, display helpers
src/attacks.*     the three attacks + reports
src/demo.*        the narrated terminal demo and operator console
src/server.*      local web server + JSON API (loopback only), embeds web/index.html
web/index.html    the dashboard (agents, trust bars, live feed, task view, attack lab, kill switch, captioned demo)
tests/tests.cpp   23 tests / 76 checks (core logic, the 3 attacks, and the dashboard API)
```

## Making a change quickly (tuning knobs)

- How hard bad work hurts: `Config::fail_mult` in `network.hpp`.
- How much reviews count: `Config::review_weight`.
- Ranking formula (trust vs claims): `Network::discover` in `network.cpp`.
- Trust memory: `TrustEngine::halflife_secs` in `trust.hpp`.
- The dashboard UI: edit `web/index.html`, then rebuild (`cmake --build build`); it is embedded into the binary.
- New skill or agent: `World::add<T>(...)` in `world.hpp`, then see `make_world` in `world.cpp`.

## Dashboard security
The server listens on `127.0.0.1` only (not reachable from other machines), serves no files except its one embedded page,
rejects every state-changing request that lacks the custom `X-AgentNet` header (blocks cross-site forged requests), sends a
strict Content-Security-Policy, and the UI escapes every server string before putting it on the page.

## Rules compliance
Test accounts and made-up data only. Agents never contact real people, spend real money or post publicly, and there
are no passwords or API keys anywhere in the repository.
