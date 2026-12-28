package org.federatedzerotrust.delegation.approval;

import jakarta.servlet.http.HttpSession;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Sign-in for the customer on this device. Each browser profile stands for one customer's device. */
@RestController
class CustomerAuthController {

    private static final String STATE = "customer.state";
    private static final String VERIFIER = "customer.verifier";

    private final CustomerAuth auth;

    CustomerAuthController(CustomerAuth auth) {
        this.auth = auth;
    }

    @GetMapping("/customer/login")
    ResponseEntity<Void> login(HttpSession session) {
        String state = CustomerAuth.randomString();
        String verifier = CustomerAuth.randomString();
        session.setAttribute(STATE, state);
        session.setAttribute(VERIFIER, verifier);
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(auth.loginUrl(state, verifier))).build();
    }

    @GetMapping("/customer/callback")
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
            return back("Login state did not match. Start the sign-in again.");
        }
        CustomerAuth.Tokens tokens = auth.exchangeCode(code, verifier);
        if (tokens == null) {
            return back("Keycloak did not issue a token for the customer app.");
        }
        CustomerSession.signIn(session, tokens);
        return back(null);
    }

    @GetMapping("/passkey/me")
    Map<String, Object> me(HttpSession session) {
        String token = CustomerSession.accessToken(session, auth);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("loggedIn", token != null);
        view.put("customer", token == null ? null : CustomerAuth.userName(token));
        return view;
    }

    @PostMapping("/passkey/logout")
    Map<String, Object> logout(HttpSession session) {
        // Only this device's session ends. Keycloak keeps its own, and the next sign-in asks again.
        session.invalidate();
        return Map.of("loggedIn", false);
    }

    private static ResponseEntity<Void> back(String loginError) {
        String target = loginError == null
                ? "/passkey.html"
                : "/passkey.html?loginError=" + URLEncoder.encode(loginError, StandardCharsets.UTF_8);
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build();
    }
}
