# Running the reference server demo

Apps and ports: Keycloak 8080, support console 8081, approval app 8082, resource API 8083,
reference authorization server 8084.

## What it shows

- **One approval, several operations.** The agent talks to the customer, picks every operation needed,
  and sends one request. The customer reads the whole list and approves it with one passkey touch.
- **The tenant sets the limits.** The tenant policy decides how often each operation may be used in the
  session (the demo: reads without limit, an email change up to 3 times so a failed try can be repeated).
  The agent cannot ask for more.
- **Each customer has their own device.** The customer signs in on their own device. They only see and
  decide on requests for themselves, and their own passkeys sign the approval.
- **The customer stays in control.** They can decline a request, or end an approval while the agent is
  working. The resource API stops accepting the session within about two seconds.

## One-time setup

1. Keycloak realm, users and clients as in `docs/KEYCLOAK.md`: users `sam` (the agent), `alice` and `bob`
   (customers, each with a password); the `agent-login` client for the agent; and the `customer-app`
   client for customer sign-in (see "Customer sign-in for the reference server" in that file).
2. Use the same client secret for the console and the authorization server. The default
   `dev-only-secret` is for local demos only. To change it, set `AS_CLIENT_SECRET` on both.
3. Start `delegation-as` (8084), `resource-server` (8083), `approval-app` (8082) and `support-console` (8081).
4. Prepare two customer devices as two browser profiles, for example "Alice device" and "Bob device".
   In each, open http://localhost:8082/passkey.html, sign in as that customer, and register a passkey.
5. Use a third browser profile for the agent.

## Run it

1. In the agent profile, open http://localhost:8081/ and sign in as `sam`.
2. Choose "Reference server", customer `alice`, and select the operations (for example read the profile and
   change the email). Request approval.
3. In the Alice device profile, the request appears on the passkey page. Compare the code with the one the agent
   reads out, check the list, and approve with the passkey. Or decline.
4. In the console: the session token appears, listing every approved operation with its limit.
5. Call the API with an approved operation (allowed). Then edit the email, the path or the method (denied).
   Call the email change more than three times (denied once the limit is used up).
6. While the session is running, end it from the Alice device ("End this approval now") and call again (denied).
7. Check that Bob's device never shows Alice's request.

## If something fails

- `invalid_client` from the authorization server: the console and the server have different secrets.
- `invalid_token` on the agent side: the agent's Keycloak token is not from `agent-login`, or Keycloak is not
  reachable from the authorization server.
- Customer page says "sign in again": the Keycloak token did not come from `customer-app`, or it expired and could
  not be refreshed. Sign in again.
- "Registration failed" on the passkey page: the page must be opened at `http://localhost:8082` (not
  `127.0.0.1`), and the browser must allow passkeys for it.
- A call is refused with "cannot confirm that the customer has not ended this approval": the resource API
  cannot reach the authorization server. It refuses rather than guess.
