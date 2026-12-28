package org.federatedzerotrust.delegation.console;

import jakarta.servlet.http.HttpSession;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;

/** Signs the support agent in to Keycloak (authorization code with PKCE) and keeps the agent's token. */
@RestController
class AgentAuthController {

    private static final String STATE = "login.state";
    private static final String VERIFIER = "login.verifier";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final CibaClient keycloak;
    private final String redirectUri;
    private final List<String> customers;
    private final String approvalUrl;

    AgentAuthController(
            CibaClient keycloak,
            @Value("${console.base-url:http://localhost:8081}") String baseUrl,
            @Value("${demo.customers:alice,bob}") List<String> customers,
            @Value("${approval.base-url:http://localhost:8082}") String approvalUrl) {
        this.keycloak = keycloak;
        this.redirectUri = baseUrl + "/callback";
        this.customers = customers;
        this.approvalUrl = approvalUrl;
    }

    @GetMapping("/login")
    ResponseEntity<Void> login(HttpSession session) {
        String state = randomString();
        String verifier = randomString();
        session.setAttribute(STATE, state);
        session.setAttribute(VERIFIER, verifier);
        String url = UriComponentsBuilder.fromUriString(keycloak.authorizationEndpoint())
                .queryParam("client_id", keycloak.agentClientId())
                .queryParam("response_type", "code")
                .queryParam("scope", "openid")
                // Always show Keycloak's sign-in form, so a different agent can sign in after sign-out.
                // Keycloak keeps its own session when only the console session ends.
                .queryParam("prompt", "login")
                .queryParam("redirect_uri", redirectUri)
                .queryParam("state", state)
                .queryParam("code_challenge", challenge(verifier))
                .queryParam("code_challenge_method", "S256")
                .build()
                .encode()
                .toUriString();
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(url)).build();
    }

    @GetMapping("/callback")
    ResponseEntity<Void> callback(
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String state,
            @RequestParam(required = false) String error,
            HttpSession session) {
        String expectedState = (String) session.getAttribute(STATE);
        String verifier = (String) session.getAttribute(VERIFIER);
        session.removeAttribute(STATE);
        session.removeAttribute(VERIFIER);
        if (error != null) {
            return back("Keycloak returned: " + error);
        }
        if (code == null || expectedState == null || !expectedState.equals(state) || verifier == null) {
            return back("Login state did not match. Start the login again.");
        }
        CibaClient.TokenResult result = keycloak.codeExchange(code, verifier, redirectUri);
        if (!result.ok()) {
            return back("Token request failed: " + result.error());
        }
        AgentSession.signIn(session, String.valueOf(result.body().get("access_token")));
        return back(null);
    }

    @GetMapping("/api/session")
    Map<String, Object> current(HttpSession session) {
        Map<String, Object> view = new LinkedHashMap<>();
        String agent = AgentSession.name(session);
        view.put("loggedIn", agent != null);
        view.put("agent", agent);
        view.put("agentTokenClaims", JwtPayload.decode(AgentSession.token(session)));
        view.put("customers", customers);
        view.put("approvalUrl", approvalUrl);
        return view;
    }

    @PostMapping("/api/logout")
    Map<String, Object> logout(HttpSession session) {
        // Only the console session ends. Keycloak's own session stays, so the next sign-in is automatic.
        session.invalidate();
        return Map.of("loggedIn", false);
    }

    private static ResponseEntity<Void> back(String loginError) {
        String target = loginError == null ? "/" : "/?loginError=" + URLEncoder.encode(loginError, StandardCharsets.UTF_8);
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build();
    }

    private static String randomString() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
