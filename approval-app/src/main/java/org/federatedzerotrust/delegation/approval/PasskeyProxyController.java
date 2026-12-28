package org.federatedzerotrust.delegation.approval;

import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Relays the customer's device page to the reference authorization server, adding the signed-in
 * customer's token. The relay does not decide who the customer is: the authorization server reads
 * that from the token. It is also not trusted with the approval itself, which is a passkey signature
 * over the exact consent context, so a compromised relay can delay an approval but not forge one.
 */
@RestController
@RequestMapping("/passkey")
class PasskeyProxyController {

    private static final String SIGN_IN_REQUIRED = "{\"error\":\"sign_in_required\"}";

    private final RestClient http = RestClient.create();
    private final String asUrl;
    private final CustomerAuth auth;

    PasskeyProxyController(@Value("${as.base-url}") String asUrl, CustomerAuth auth) {
        this.asUrl = asUrl;
        this.auth = auth;
    }

    @GetMapping("/enroll/challenge")
    ResponseEntity<String> enrollChallenge(HttpSession session) {
        return get("/enroll/challenge", session);
    }

    @GetMapping("/status")
    ResponseEntity<String> status(HttpSession session) {
        return get("/enroll/status", session);
    }

    @PostMapping("/enroll")
    ResponseEntity<String> enroll(@RequestBody String body, HttpSession session) {
        return post("/enroll", body, session);
    }

    @GetMapping("/pending")
    ResponseEntity<String> pending(HttpSession session) {
        return get("/approval/pending", session);
    }

    @GetMapping("/sessions")
    ResponseEntity<String> sessions(HttpSession session) {
        return get("/approval/sessions", session);
    }

    @PostMapping("/approve/{authReqId}")
    ResponseEntity<String> approve(@PathVariable String authReqId, @RequestBody String body, HttpSession session) {
        return post("/approval/" + encode(authReqId), body, session);
    }

    @PostMapping("/end/{authReqId}")
    ResponseEntity<String> end(@PathVariable String authReqId, HttpSession session) {
        return post("/approval/" + encode(authReqId) + "/end", "{}", session);
    }

    private ResponseEntity<String> get(String path, HttpSession session) {
        String token = CustomerSession.accessToken(session, auth);
        if (token == null) {
            return signInRequired();
        }
        try {
            return http.get().uri(asUrl + path).headers(h -> h.setBearerAuth(token)).retrieve()
                    .onStatus(s -> true, (request, response) -> { })
                    .toEntity(String.class);
        } catch (RestClientException e) {
            return unreachable();
        }
    }

    private ResponseEntity<String> post(String path, String body, HttpSession session) {
        String token = CustomerSession.accessToken(session, auth);
        if (token == null) {
            return signInRequired();
        }
        try {
            return http.post().uri(asUrl + path).headers(h -> h.setBearerAuth(token))
                    .contentType(MediaType.APPLICATION_JSON).body(body).retrieve()
                    .onStatus(s -> true, (request, response) -> { })
                    .toEntity(String.class);
        } catch (RestClientException e) {
            return unreachable();
        }
    }

    private static ResponseEntity<String> signInRequired() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).contentType(MediaType.APPLICATION_JSON)
                .body(SIGN_IN_REQUIRED);
    }

    private static ResponseEntity<String> unreachable() {
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":\"authorization server not reachable\"}");
    }

    private static String encode(String s) {
        return java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8);
    }
}
