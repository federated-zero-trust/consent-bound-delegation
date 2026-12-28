package org.federatedzerotrust.delegation.approval;

import jakarta.servlet.http.HttpSession;

/** What the approval app remembers about the signed-in customer, in the server-side HTTP session. */
final class CustomerSession {

    private static final String TOKENS = "customer.tokens";

    private CustomerSession() {
    }

    static void signIn(HttpSession session, CustomerAuth.Tokens tokens) {
        session.setAttribute(TOKENS, tokens);
    }

    /**
     * @return a usable access token, refreshed when it is about to expire, or null when nobody is
     *         signed in or the sign-in cannot be renewed
     */
    static String accessToken(HttpSession session, CustomerAuth auth) {
        CustomerAuth.Tokens t = (CustomerAuth.Tokens) session.getAttribute(TOKENS);
        if (t == null) {
            return null;
        }
        long now = System.currentTimeMillis() / 1000;
        if (now + 15 < t.expiresAt()) {
            return t.accessToken();
        }
        CustomerAuth.Tokens fresh = t.refreshToken() == null ? null : auth.refresh(t.refreshToken());
        if (fresh == null) {
            session.removeAttribute(TOKENS);
            return null;
        }
        session.setAttribute(TOKENS, fresh);
        return fresh.accessToken();
    }
}
