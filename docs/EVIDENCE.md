# Evidence: what the prototype shows, and what it does not

This repository is a reference implementation of the consent-bound delegation profile. This page lists
what is shown, how to reproduce it, and what is still open. Keep it in step with the code: claim only what
a test or a documented run demonstrates.

## Two ways to run the same story

| | Stock Keycloak delegation (baseline) | Reference server (this profile) |
|---|---|---|
| Agent identity | Keycloak sign-in | Keycloak sign-in (same) |
| Customer identity on the approval device | None: the approval page is open to anyone | Keycloak sign-in per customer device; the server reads the name from the verified token |
| Customer approval | Approval page, no passkey | Passkey signature over the exact list of operations |
| What is approved | Not in the token | The list of operations, hashed into the token (`ops`) |
| Several operations in one approval | No | Yes, up to 10 |
| Use limits | None | Set by the tenant policy per operation |
| Customer can decline or end an approval | No | Yes, and the resource API honours it within about two seconds |
| Resource API can tell whether a call was approved | No | Yes |

## Reproducible tests (no browser, no network)

`./gradlew :delegation-common:test` runs `AttackTest` against the protocol core, with software passkeys for
two customers. The tests were also checked by breaking each security check on purpose and confirming that a test
fails.

### The approval and the tokens

| # | Scenario | Expected |
|---|---|---|
| A1 | Exchange the same approval token twice | Refused (`invalid_grant`) |
| A2 | Another actor uses someone else's approval token | Refused, and the real actor can still use it |
| A3 | Session token checked against an operation the customer did not approve | Not in the token |
| A4 | Ask for the token before the customer approves | `authorization_pending` |
| A5 | Passkey signature made for one request, sent for another | Refused |
| A6 | Passkey not enrolled for the customer, or signature from another key | Refused |
| A7 | Approval made on a phishing origin | Refused |
| A8 | Approval without user verification | Refused |
| A9 | Replay of an approval after it was used | Refused |
| A10 | Approve or collect after the request expired | Refused, `expired_token` |
| A11 | Another actor collects the approval token | Refused |
| A12 | Collect the CIBA result twice | Second collection refused |
| A13 | Operation the tenant policy never allows, or an actor not in the policy | `access_denied` before the customer is asked |
| A14 | Actor delegates to themselves | Refused |
| A15 | Unknown customer versus known customer | Same response shape and polling outcomes |
| A16 | Approval token presented as an access token | Refused |
| A17 | Session token presented as an approval token | Refused |
| A18 | Use limits at the resource server | Limit enforced; a use is given back after an API failure; unlimited operations are not counted |
| A19 | Session token after its lifetime | Refused |
| A20 | Forged signature, `alg: none`, tampered claims | Refused |
| A21 | Token meant for another resource server | Refused |

### Bundles (one approval, several operations)

| # | Scenario | Expected |
|---|---|---|
| B1 | One approval covers every operation in the list | One passkey decision, all operations in the token |
| B2 | The passkey signature for one bundle is used for another | Refused |
| B3 | One forbidden operation in the bundle | The whole request is refused |
| B4 | Use limits | Taken from the tenant policy, not from the agent |
| B5 | Empty, duplicate or oversized bundle | Refused |

### Each customer has their own device and identity

| # | Scenario | Expected |
|---|---|---|
| C1 | Bob, signed in on his own device with his own valid passkey, approves Alice's request | Refused; the request stays pending |
| C2 | Bob's device lists pending requests and sessions | Only Bob's |
| C3 | An enrollment challenge issued to Bob is used to register a key for Alice | Refused; the key is not Alice's |
| C4 | Alice approves from a second registered device | Accepted |
| C5 | Alice declines | The agent is told `access_denied`; the request cannot be approved later |
| C6 | Alice ends the approval before the agent starts | The exchange is refused |
| C7 | Alice ends a running session | The resource server's revocation list contains it, then drops it after expiry |
| C8 | Bob tries to decline or end Alice's request or session | Refused |
| C9 | A session listed to the customer | Only while the token could still be used |

The authorization server derives the customer's name from the verified Keycloak token of the customer app,
not from anything the page sends. That part runs in the Spring layer and is covered by the live demo (see
`docs/evidence/TEST_PLAN.md`), not by `AttackTest`.

## Live demo (needs the five apps, Keycloak, two browser profiles)

See `docs/REFERENCE_SERVER.md` and `docs/evidence/TEST_PLAN.md`. The most useful pair of runs:

1. **Reference server mode.** The agent asks for "read the profile" and "change alice's email to
   `new@example.org`". Alice approves both with one passkey touch on her own device. The agent reads (allowed,
   repeatedly) and changes the email (allowed). The agent edits the email and calls again: **denied, "not one of
   the operations the customer approved"**.
2. **Stock Keycloak mode.** The same steps. The edited call is **allowed**, because the tenant policy permits
   email changes by this agent and the token does not say which email the customer approved.

## Not shown yet (do not claim these)

- **Sender-constrained tokens** (mTLS or DPoP). The session token is a bearer token, so a stolen token can be
  used for the approved operations until it expires or the customer ends the approval. This matters more now
  that a token covers several operations over ten minutes.
- **Passkey attestation checks and a second factor for adding a device.** A signed-in customer can add a passkey.
- **Customer sign-in strength.** The demo uses a Keycloak password sign-in.
- **Persistent storage, multiple instances, rate limits.** Use counts and revocations are in memory.
- **Instant revocation.** The resource server learns of an ended approval within about two seconds, and refuses
  calls when it cannot reach the authorization server to check.
- **The typed operation algebra and segment-aware matching** from the paper. The demo compares the exact
  operation hash.
- **Performance numbers.** No latency or size measurements have been taken.
- **A port to a real identity provider as an extension.** The reference server is standalone; Keycloak signs the
  people in and is the baseline.
- **A formal model** of the properties.
- **Scale of the tenant policy.** The demo policy has two rules.

## Before putting any of this in the paper

- Run the whole demo end to end and record what you observed, with dates and versions.
- Tag a release and archive it (for example with Zenodo) so the paper can cite a fixed version.
- State plainly that the implementation is a reference prototype, and list the open items above.
