package org.federatedzerotrust.delegation.console;

import jakarta.servlet.http.HttpSession;

/** What the console remembers about the signed-in agent, in the server-side HTTP session. */
final class AgentSession {

    private static final String TOKEN = "agent.token";

    private AgentSession() {
    }

    static void signIn(HttpSession session, String accessToken) {
        session.setAttribute(TOKEN, accessToken);
    }

    static String token(HttpSession session) {
        return (String) session.getAttribute(TOKEN);
    }

    /** @return the agent's Keycloak user name, or null when nobody is signed in */
    static String name(HttpSession session) {
        String token = token(session);
        return token == null ? null : JwtPayload.claim(token, "preferred_username");
    }
}
