# Test and evidence plan

Do the steps in order. Take a screenshot at each step marked with a camera. Save screenshots in
`docs/evidence/screenshots/` with the case id in the name (for example `A1-approved-allowed.png`), and fill in
`RUN-LOG.md`. Never commit full tokens, passwords or client secrets. Decoded claims are fine.

## 0. Setup
- Keycloak, `agent-login` and `customer-app` clients, users `sam`, `alice`, `bob` (see `docs/KEYCLOAK.md`).
- Three browser profiles: **Agent**, **Alice device**, **Bob device**.
- Start `delegation-as`, `resource-server`, `approval-app`, `support-console`.
- In each customer profile, open http://localhost:8082/passkey.html, sign in as that customer, register a passkey.
- Fill the header of `RUN-LOG.md` (date, versions, git commit).

## 1. Automated tests
`./gradlew :delegation-common:test --rerun-tasks 2>&1 | tee docs/evidence/logs/attack-tests.txt`
Expected: all tests pass. Keep the output.

## 2. Reference server, one bundle (Agent profile signed in as sam; mode "Reference server", customer alice)

| # | Case | Steps | Expected |
|---|---|---|---|
| R1 | Bundle approval | Select "Read profile" and "Change email". Request approval. On Alice's device, check the list and approve once | 📷 Approval screen on Alice's device showing both operations. Console shows the token with two "approved" rows |
| R2 | Approved read, repeated | Choose "GET /api/customers/alice" and call it 5 times | Allowed every time (unlimited) |
| R3 | Approved email change | Choose the PATCH entry and call it | 📷 Allowed |
| R4 | Retry limit | Call the same PATCH 3 more times | Allowed up to 3 uses in total, then denied: "used up" 📷 |
| R5 | Edited email | New request and approval, then change the email in step 5 before calling | 📷 Denied: not one of the approved operations |
| R6 | Other customer | Change the path to `/api/customers/bob` | 📷 Denied |
| R7 | Operation not in the bundle | Select only "Read profile", approve, then call PATCH email | 📷 Denied |
| R8 | Forbidden by policy | Select "Delete account" | 📷 Request refused before the customer is asked |
| R9 | Session expiry | Wait about ten minutes after approving, then call | Denied: token expired |

## 3. Each customer has their own device

| # | Case | Steps | Expected |
|---|---|---|---|
| D1 | Own inbox | Agent requests for alice. Look at Bob's device | 📷 Bob's device shows nothing. Alice's shows the request |
| D2 | Wrong customer | Agent requests for bob. Look at Alice's device | Alice's device shows nothing for it |
| D3 | Decline | Alice declines a request | 📷 Console status shows `declined` |
| D4 | End a running session | Approve a bundle, make one allowed call, then on Alice's device press "End this approval now". Call again within a few seconds | 📷 Denied: the customer ended this approval |
| D5 | Second device | Register a second passkey for Alice (another profile or a virtual authenticator) and approve with it | Accepted |
| D6 | Agent's token as customer | Open http://localhost:8082/customer/login and sign in as `sam` | `sam` sees an empty inbox. Nothing for alice or bob |

## 4. Baseline contrast (mode "Keycloak delegation (stock baseline)")

| # | Case | Expected (write down what you see) |
|---|---|---|
| B1 | Approved operation | Allowed |
| B2 | Edited email after approval | Allowed, which is the weakness the paper describes 📷 |
| B3 | Other customer's path | Denied |
| B4 | DELETE | Denied by the tenant policy |
| B5 | The approval page | Open to anyone: http://localhost:8082/ has no sign-in 📷 |

## 5. Freeze
- Redact, commit, tag `v0.1.0`, create a GitHub release, and archive it on Zenodo for a DOI.
- Send the filled `RUN-LOG.md` table and the DOI.
