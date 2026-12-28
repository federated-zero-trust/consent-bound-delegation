# Running Keycloak without Docker

## Install and start

1. Download the latest Keycloak distribution zip from the Keycloak website (the 26.8.x line at the
   time of writing) and unzip it **next to** this project folder, for example
   `../keycloak-26.8.3/`. A `keycloak-*` folder inside the repo is git-ignored if you prefer to
   keep it there.
2. Make sure `java -version` shows a supported JDK. Keycloak 26.x supports OpenJDK 17, 21 and 25.
3. Tell Keycloak where the approval app's channel endpoint is, then start it in development mode.

   Linux or macOS:

   ```bash
   bin/kc.sh start-dev \
     --spi-ciba-auth-channel-ciba-http-auth-channel-http-authentication-channel-uri=http://localhost:8082/channel/authenticate
   ```

   Windows (PowerShell):

   ```powershell
   bin\kc.bat start-dev `
     --spi-ciba-auth-channel-ciba-http-auth-channel-http-authentication-channel-uri=http://localhost:8082/channel/authenticate
   ```

   The same setting can be given as the environment variable
   `KC_SPI_CIBA_AUTH_CHANNEL_CIBA_HTTP_AUTH_CHANNEL_HTTP_AUTHENTICATION_CHANNEL_URI`.
4. Open `http://localhost:8080` and create the initial admin user when prompted.

Development mode uses an embedded database and relaxed security. It is for local work only.

## Realm setup for phase 1a

The admin console labels may differ slightly between Keycloak versions.

1. **Create a realm** named `delegation-demo`.
2. **Create two users** with passwords set (turn "Temporary" off):
   - `alice`, the customer. Give her an email address.
   - `sam`, the support agent.
3. **Check the CIBA policy** under *Authentication > Policies > CIBA Policy*. Token delivery mode
   should be `poll`. The defaults for expiry and interval are fine.
4. **Create the client** `support-console`:
   - Client authentication: **On** (confidential).
   - Standard flow and direct access grants: you can turn them off.
   - Enable the **OIDC CIBA Grant** in the capability settings.
   - Open the *Credentials* tab and copy the client secret.
5. **Give the console its secret** before starting it, for example:
   - Linux or macOS: `export CONSOLE_CLIENT_SECRET=<secret>`
   - Windows PowerShell: `$env:CONSOLE_CLIENT_SECRET="<secret>"`
   - In IntelliJ: add `CONSOLE_CLIENT_SECRET=<secret>` to the run configuration's environment variables.

## Try it

1. Start Keycloak (above), then `approval-app` (8082), then `support-console` (8081).
2. Open `http://localhost:8081/` and click **Request customer approval**. The page shows a short
   code like `BC-aL-HyWY1QFZj` and the status `pending`.
3. Open `http://localhost:8082/`. The same code and the exact operation appear. Compare the code,
   then click **Approve**.
4. The console status changes to `approved`. **Deny** gives `denied`.

If step 2 fails with an error from Keycloak, read the message on the page first. Common causes:
the CIBA grant is not enabled on the client, the client secret is wrong, or the user name in the
form does not exist in the realm.

## Full demo: agent, customer approval, delegated token, resource API

Flow: the agent signs in to the console (agent token) -> picks a customer and an operation ->
CIBA request to the customer -> customer approves -> console gets the customer token (with
`may_act`) -> token exchange with the customer token and the agent token gives the delegated token
(`sub` = customer, `act` = agent) -> the agent calls the resource API with it -> the resource
API allows or denies by policy.

Keycloak 26.8 supports this with a preview feature. Everything here was read from the Keycloak
source, so expect to adjust names while testing.

1. Start Keycloak with the preview features, in a realm created AFTER they were on (the delegation
   scopes are only added to new realms):
   `bin/kc.sh start-dev --features=token-exchange-delegation,parameterized-scopes,admin-fine-grained-authz:v2`
   (plus the CIBA option from above).
2. Users: `alice` and `bob` (customers) and `sam` (the agent), each with a password, first name,
   last name and email.
3. Client `support-console` (the CIBA client): client authentication on, "Standard token exchange"
   on, "Consent required" on, CIBA grant on. Its secret goes in `CONSOLE_CLIENT_SECRET`.
4. Client `agent-login` (the agent's sign-in): client authentication off (public), "Standard flow" on,
   "Consent required" off. Valid redirect URI `http://localhost:8081/callback`. Under its dedicated
   scope add an *Audience* mapper that adds `support-console` to the access token, because Keycloak
   requires the agent token to be meant for the client doing the exchange.
5. Fine-grained admin permissions (v2), in *Realm settings > Admin permissions*: a permission on
   the *Users* type with the `delegate` scope, enforced on *All users*, with a User policy that
   selects `sam`. Without it Keycloak silently drops the delegation scope.
6. Optional, to show `name` and `email` inside `act`: add *Parameterized Scope User Property*
   mappers to the client scope `delegation:user` (user attribute `email`, claim `may_act.email`;
   `username` -> `may_act.preferred_username`; `firstName` -> `may_act.given_name`;
   `lastName` -> `may_act.family_name`). `act` is a copy of `may_act`.
7. Start `approval-app` (8082), `resource-server` (8083) and `support-console` (8081). The console
   needs `CONSOLE_CLIENT_SECRET`.

Resource API policy (see `DelegationPolicy`): `sam` may `GET /api/customers/{customer}` and
`PATCH /api/customers/{customer}/email`. Everything else is denied. The API also denies a token
without `act`, an invalid or expired token, and a call that targets a customer other than the
token's subject.

Try: sign in as `sam`, pick `alice`, change the email, approve at http://localhost:8082/ (Keycloak
may show its own consent page too, tell us what you see), then call the API. Then change the
method to DELETE, or the path to `/api/customers/bob/email`, and see the API deny.

Known gap against the paper: Keycloak's `may_act` is a standing rule, not a one-time approval of
this exact operation. The token does not carry the consent hash, so the API cannot tell whether a
call is the operation the customer approved. In the demo, the policy (not the approval) is what stops
a different operation. Closing that gap is the phase 2 extension.

## What phase 1a does not do yet

- The approval page does not authenticate the customer. Anyone who can open it can approve.
- Keycloak authenticates the client but not the agent, so the `actor` field is only a claim.
- The operation is carried as an extra request parameter, which Keycloak forwards but does not
  bind into the tokens it issues. Binding it into the delegated token is phase 2 work.

## How Keycloak's CIBA hand-off works (read from the source)

Read from the Keycloak source code (December 2026 main branch), not from the documentation:

- Keycloak POSTs JSON to the configured channel URI with a bearer token. The body has
  `binding_message`, `login_hint`, `scope`, `acr_values` and every unknown request parameter.
  It expects HTTP **201** back.
- The device reports its decision by POSTing `{"status": "SUCCEED"}` (or `CANCELLED` or
  `UNAUTHORIZED`) with that same bearer token to
  `/realms/{realm}/protocol/openid-connect/ext/ciba/auth/callback`.
- Extra request parameters are forwarded to the approval app, but Keycloak keeps **at most 5** of
  them and silently drops any whose value is **longer than 200 characters**. A normal consent
  context is longer than that, so the demo base64url-encodes it and splits it into `cc_0`,
  `cc_1`, and so on (`ConsentTransport`). Operations larger than about 700 bytes are refused.
  The paper's design has the authorization server store the context instead; that needs the
  extension planned for phase 2.
- `binding_message` must match `^[a-zA-Z0-9-._+/!?#]{1,50}$`, which is why the demo uses a short
  code derived from the consent context hash.
- Keycloak does not authenticate the person approving. The bearer token alone authorizes the
  callback, so the approval app is where the customer must be authenticated.

## Still to review

- Keycloak's *token exchange delegation* feature (experimental in 26.7, preview in 26.8) already
  does things with `may_act`, consent and audit. It overlaps with this project, so read it before
  writing extensions, and cite it in the paper's related work if it is relevant.
- Which parts of the profile need a custom extension (SPI) and which can be configured.

## Customer sign-in for the reference server (per-customer devices)

In the reference server flow each customer signs in on their own device (the approval app) with
Keycloak, and the authorization server reads the customer's name from that sign-in. Add one more
client in the same realm (`delegation-demo`):

1. Clients, **Create client**. Client ID `customer-app`, client type OpenID Connect.
2. Capability config: **Client authentication off** (public client), **Standard flow on**. Direct access
   grants off. Consent required off.
3. Valid redirect URIs: `http://localhost:8082/customer/callback`. Web origins: `http://localhost:8082`.
4. Make sure the users `alice` and `bob` have passwords (Credentials tab, temporary off), a first name,
   last name and email.
5. Client scopes: keep the default `profile` scope, so the token has `preferred_username`.

Each customer device is a separate browser profile (for example "Alice device" and "Bob device"), because
browsers keep passkeys and Keycloak sessions per profile. The page always asks for the password
(`prompt=login`), so a sign-in left over from the agent in the same browser is not reused.

The agent's sign-in client `agent-login` is unchanged. The authorization server accepts a customer
token only if it was issued to `customer-app`, and an agent token only if it was issued to `agent-login`.
