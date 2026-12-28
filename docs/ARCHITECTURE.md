# Architecture

This document maps the demo to the design in the accompanying paper draft ("Beyond
Impersonation: Consent-Bound Human-to-Human Delegation Using CIBA and OAuth 2.0 Token
Exchange"). Where the demo is simpler than the paper, it says so.

## Roles

| Paper | Demo |
|---|---|
| Subject S (customer) | A user in the Keycloak realm, with a registered passkey on the approval app |
| Actor A (support staff) | A user in the Keycloak realm, authenticated at the support console |
| Client | `support-console` |
| Authorization server (AS) | Keycloak, plus extensions for what stock Keycloak does not do |
| Resource server (RS) | `resource-server` |
| Approval device | `approval-app` |

## Flow

```
Support console        Keycloak (AS)             Approval app / customer        Resource server
      |  1. CIBA request (actor, subject, exact operation)  |                            |
      |------------------>|                                  |                            |
      |                   | 2. verify actor and client       |                            |
      |                   | 3. ask for approval ------------>|                            |
      |                   |                                  | 4. show operation, passkey |
      |                   |<------- 5. signed approval ------|                            |
      |  6. intermediate token (one-time, AS audience only)  |                            |
      |<------------------|                                  |                            |
      |  7. token exchange (RFC 8693)                        |                            |
      |------------------>|                                  |                            |
      |  8. delegated token: sub = customer, act = agent     |                            |
      |<------------------|                                  |                            |
      |  9. API call with the delegated token ------------------------------------------->|
      |                                                      |   10. validate, check scope |
```

## What the demo does and does not cover yet

| Paper element | Phase 0 | Planned |
|---|---|---|
| Consent context G | Reduced form in `ConsentContext` (subject, actor, operation, nonce, window) | Remaining fields of G |
| Canonical form | Small JCS-style writer in `CanonicalJson` | A full RFC 8785 library |
| Typed operation algebra | Flat `Operation` record | Segment-aware matching and meet table |
| Approval bound to the exact operation | Hash computed by `ConsentContext.hash()` | Passkey assertion with the hash as the challenge |
| One-time redemption | Not yet | Keycloak extension with atomic state change |
| Sender-constrained tokens | Not yet | mTLS or DPoP |
| Uniform response for unknown users | Not yet | Part of the Keycloak extension or a front proxy |
| Baselines B4 and B5 | Not yet | Phase 3 |

## Security notes for the demo

- Development keys and passwords only. Never reuse real credentials.
- Do not expose these ports to a network you do not control.
- The approval step relies on WebAuthn, which browsers allow on `localhost` without HTTPS.
