# consent-bound-delegation

A reference implementation, in progress, of **consent-bound human-to-human delegation** with
OAuth 2.0: a support agent or administrator acts on a customer's account only after the customer
approves the exact operation on their own device (CIBA), and the API can verify both people.
The delegated token carries the customer as `sub` and the agent as `act`.

> **Status: reference prototype, in progress.** The full flow runs against stock Keycloak delegation
> (baseline) and against a standalone reference authorization server that adds the paper's
> operation binding, passkey approval and one-time use. Sender-constrained tokens, protected passkey
> enrollment and measurements are not done yet; see [docs/EVIDENCE.md](docs/EVIDENCE.md) for exactly
> what is and is not shown. This is a research demo, not production software, and it must not be
> used to protect real accounts.

## How it works (target design)

1. The support console (the actor's client) sends a signed CIBA request naming the customer and
   the exact operation (as a RAR `authorization_details` entry).
2. The authorization server verifies the actor and the client, then asks the customer's approval
   device to approve that exact operation.
3. The customer approves with a passkey. The approval is signed over a hash of the consent
   context, so it cannot be reused for a different operation.
4. The console exchanges the resulting one-time token (RFC 8693) for a short-lived,
   sender-constrained delegated token.
5. The resource server validates the token, checks that the requested operation is inside what
   the customer approved, and records both identities.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the modules, the flow and the roadmap.

## Modules

| Module | Port | Role |
|---|---|---|
| `delegation-common` | n/a | Plain Java library: the protocol core (request, passkey approval, token exchange, validation), crypto helpers and the attack tests |
| `support-console` | 8081 | The actor's client (Spring Boot) |
| `approval-app` | 8082 | The customer's own device: sign-in, passkey registration, approval of a whole list of operations, decline or end (`/passkey.html`); also the open baseline inbox for stock Keycloak |
| `resource-server` | 8083 | The protected API that checks the delegated token |
| `delegation-as` | 8084 | Reference authorization server for the profile (passkey approval, operation-bound tokens) |
| Keycloak (not in this repo) | 8080 | Signs the agent in; also the stock-delegation baseline. Run from its distribution zip |

## Prerequisites

- JDK 25 (Gradle 9.1 or later is required to run on Java 25; the wrapper pins Gradle 9.7.1)
- IntelliJ IDEA (import the root folder as a Gradle project)
- No Docker needed for now

## Build and run

From IntelliJ, open the Gradle tool window and run `bootRun` for each app, or use a terminal:

```bash
./gradlew build                      # compile and run all tests
./gradlew :support-console:bootRun   # http://localhost:8081/api/ping
./gradlew :approval-app:bootRun      # http://localhost:8082/
./gradlew :resource-server:bootRun   # http://localhost:8083/api/ping
./gradlew :delegation-as:bootRun     # http://localhost:8084/
./gradlew :delegation-common:test    # the attack tests, no servers needed
```

On Windows use `gradlew.bat` instead of `./gradlew`.

Quick check that the shared library is wired in:

```bash
curl http://localhost:8083/api/demo/consent-hash
```

It prints a base64url SHA-256 hash of a fixed sample consent context.

## Keycloak (no Docker)

See [docs/KEYCLOAK.md](docs/KEYCLOAK.md). Short version: download the Keycloak distribution zip,
unzip it next to this folder, and run `bin/kc.sh start-dev` (or `bin\kc.bat start-dev` on
Windows).

## Roadmap

- **Phase 0, done:** skeleton, shared library, Keycloak notes.
- **Phase 1, done (stock Keycloak baseline):** agent sign-in, CIBA request carrying the exact operation,
  customer approval page, token exchange for a delegated token (`sub` = customer, `act` = agent),
  and a resource API that checks both people against a tenant policy.
- **Phase 2a, in progress (reference server):** a standalone authorization server (`delegation-as`) with
  one passkey approval for a list of operations, per-customer sign-in and devices, tenant-set use limits,
  customer-controlled decline and end, and attack tests (`./gradlew :delegation-common:test`). See `docs/EVIDENCE.md` and
  `docs/REFERENCE_SERVER.md`.
- **Phase 2b, next:** sender-constrained tokens (DPoP or mTLS), passkey attestation and protected
  enrollment, measurements, and the typed operation algebra from the paper.
- **Phase 3:** baselines from the paper, latency and size numbers, a Docker setup, a formal model.

## License

Apache-2.0. Choose it when you create the repository on GitHub so the license file is added for you.
