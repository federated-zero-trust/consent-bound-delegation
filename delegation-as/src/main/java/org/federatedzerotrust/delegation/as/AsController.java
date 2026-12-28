package org.federatedzerotrust.delegation.as;

import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.federatedzerotrust.delegation.common.Actor;
import org.federatedzerotrust.delegation.common.MiniJson;
import org.federatedzerotrust.delegation.common.Operation;
import org.federatedzerotrust.delegation.common.ProfileServer;
import org.federatedzerotrust.delegation.common.ProtocolException;
import org.federatedzerotrust.delegation.common.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The endpoints of the reference authorization server:
 * a CIBA-style request endpoint, the token endpoint (CIBA grant and RFC 8693 token exchange),
 * the key set, and the endpoints the customer's approval device uses.
 */
@RestController
class AsController {

    private static final String CIBA_GRANT = "urn:openid:params:grant-type:ciba";
    private static final String EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

    private final ProfileServer server;
    private final ActorVerifier actors;
    private final CustomerVerifier customers;

    AsController(ProfileServer server, ActorVerifier actors, CustomerVerifier customers) {
        this.server = server;
        this.actors = actors;
        this.customers = customers;
    }

    // ---- for the actor's client -----------------------------------------------------------------

    @PostMapping(value = "/bc-authorize", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<String> authorize(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestParam Map<String, String> form) {
        Actor actor = actors.authenticate(authorization, form.get("actor_token"));
        List<Operation> operations = operationsFrom(form.get("authorization_details"));
        ProfileServer.AuthResponse r = server.authorize(actor, form.get("login_hint"), operations);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("auth_req_id", r.authReqId());
        body.put("expires_in", r.expiresIn());
        body.put("interval", r.interval());
        body.put("binding_message", r.bindingMessage());
        body.put("consent_context", r.consentContext());
        return json(HttpStatus.OK, body);
    }

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    ResponseEntity<String> token(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestParam Map<String, String> form) {
        Actor actor = actors.authenticate(authorization, form.get("actor_token"));
        String grant = form.get("grant_type");
        ProfileServer.TokenResponse r;
        Map<String, Object> body = new LinkedHashMap<>();
        if (CIBA_GRANT.equals(grant)) {
            r = server.pollCiba(actor, form.get("auth_req_id"));
        } else if (EXCHANGE_GRANT.equals(grant)) {
            r = server.exchange(actor, form.get("subject_token"));
            body.put("issued_token_type", "urn:ietf:params:oauth:token-type:access_token");
        } else {
            throw new ProtocolException("unsupported_grant_type", "unsupported grant type");
        }
        body.put("access_token", r.accessToken());
        body.put("token_type", r.tokenType());
        body.put("expires_in", r.expiresIn());
        return json(HttpStatus.OK, body);
    }

    @GetMapping("/jwks.json")
    ResponseEntity<String> jwks() {
        return json(HttpStatus.OK, Map.of("keys", List.of(server.signingJwk())));
    }

    // ---- for the customer's approval device -----------------------------------------------------
    // Every call carries the signed-in customer's Keycloak token. The customer is read from it.

    /** Starts a passkey registration for the signed-in customer. */
    @GetMapping("/enroll/challenge")
    ResponseEntity<String> enrollChallenge(@RequestHeader(value = "Authorization", required = false) String authorization) {
        String customer = customers.authenticate(authorization);
        return json(HttpStatus.OK, Map.of("challenge", server.enrollChallenge(customer)));
    }

    /** How many passkeys the signed-in customer has, so the device page can offer registration only when needed. */
    @GetMapping("/enroll/status")
    ResponseEntity<String> enrollStatus(@RequestHeader(value = "Authorization", required = false) String authorization) {
        String customer = customers.authenticate(authorization);
        return json(HttpStatus.OK, Map.of("registered", server.credentialCount(customer)));
    }

    @PostMapping(value = "/enroll", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<String> enroll(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @RequestBody String body) {
        String customer = customers.authenticate(authorization);
        Map<String, Object> in = MiniJson.parseObject(body);
        server.enroll(customer, text(in, "challenge"), text(in, "credentialId"),
                bytes(in, "publicKey"), bytes(in, "clientDataJSON"));
        return json(HttpStatus.OK, Map.of("enrolled", true));
    }

    /** Requests waiting for the signed-in customer. */
    @GetMapping("/approval/pending")
    ResponseEntity<String> pending(@RequestHeader(value = "Authorization", required = false) String authorization) {
        String customer = customers.authenticate(authorization);
        List<Object> out = new ArrayList<>();
        for (ProfileServer.ApprovalView v : server.pendingFor(customer)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("auth_req_id", v.authReqId());
            m.put("consent_context", v.consentContext());
            m.put("challenge", v.challenge());
            m.put("binding_message", v.bindingMessage());
            m.put("expires_at", v.expiresAt());
            m.put("credential_ids", v.credentialIds());
            out.add(m);
        }
        return json(HttpStatus.OK, out);
    }

    /**
     * The passkey assertion over the consent context hash. The relay in between is not trusted, and
     * the customer must also be the signed-in one the request is for.
     */
    @PostMapping(value = "/approval/{authReqId}", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<String> approve(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @PathVariable String authReqId, @RequestBody String body) {
        String customer = customers.authenticate(authorization);
        Map<String, Object> in = MiniJson.parseObject(body);
        ProfileServer.Decision d = server.approve(customer, authReqId, text(in, "credentialId"),
                bytes(in, "authenticatorData"), bytes(in, "clientDataJSON"), bytes(in, "signature"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("approved", true);
        out.put("context_hash", d.contextHash());
        return json(HttpStatus.OK, out);
    }

    /** The customer declines a waiting request, or ends an approved one. */
    @PostMapping("/approval/{authReqId}/end")
    ResponseEntity<String> end(
            @RequestHeader(value = "Authorization", required = false) String authorization,
            @PathVariable String authReqId) {
        server.end(customers.authenticate(authorization), authReqId);
        return json(HttpStatus.OK, Map.of("ended", true));
    }

    /** Approved requests of the signed-in customer that can still be used. */
    @GetMapping("/approval/sessions")
    ResponseEntity<String> sessions(@RequestHeader(value = "Authorization", required = false) String authorization) {
        List<Object> out = new ArrayList<>();
        for (ProfileServer.SessionView v : server.sessionsFor(customers.authenticate(authorization))) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("auth_req_id", v.authReqId());
            m.put("consent_context", v.consentContext());
            m.put("binding_message", v.bindingMessage());
            m.put("ends_at", v.endsAt());
            m.put("started", v.started());
            out.add(m);
        }
        return json(HttpStatus.OK, out);
    }

    /** For resource servers: sessions the customer ended that could still be running. */
    @GetMapping("/revocations")
    ResponseEntity<String> revocations() {
        return json(HttpStatus.OK, Map.of("revoked_ch", server.revokedContextHashes()));
    }

    /** The decision records, for the evidence. */
    @GetMapping("/audit/decisions")
    ResponseEntity<String> decisions() {
        List<Object> out = new ArrayList<>();
        for (ProfileServer.Decision d : server.decisions()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("auth_req_id", d.authReqId());
            m.put("customer", d.customer());
            m.put("credential_id", d.credentialId());
            m.put("context_hash", d.contextHash());
            m.put("decided_at", d.decidedAt());
            out.add(m);
        }
        return json(HttpStatus.OK, out);
    }

    @GetMapping("/")
    String home() {
        return "delegation-as ok; profile=" + Profile.NAME;
    }

    // ---- errors ---------------------------------------------------------------------------------

    @ExceptionHandler(ProtocolException.class)
    ResponseEntity<String> protocolError(ProtocolException e) {
        HttpStatus status = switch (e.error()) {
            case "invalid_client", "invalid_token" -> HttpStatus.UNAUTHORIZED;
            case "access_denied" -> HttpStatus.FORBIDDEN;
            default -> HttpStatus.BAD_REQUEST;
        };
        return json(status, Map.of("error", e.error(), "error_description", String.valueOf(e.getMessage())));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<String> badRequest(IllegalArgumentException e) {
        return json(HttpStatus.BAD_REQUEST, Map.of("error", "invalid_request", "error_description", "malformed request"));
    }

    // ---- helpers --------------------------------------------------------------------------------

    /** Reads the RAR objects of type human_actor_delegation: one operation per object. */
    private static List<Operation> operationsFrom(String authorizationDetails) {
        if (authorizationDetails == null) {
            throw new ProtocolException("invalid_request", "authorization_details is required");
        }
        Object parsed;
        try {
            parsed = MiniJson.parse(authorizationDetails);
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("invalid_authorization_details", "authorization_details is not valid JSON");
        }
        if (!(parsed instanceof List<?> list) || list.isEmpty()) {
            throw new ProtocolException("invalid_authorization_details", "expected a non-empty array");
        }
        List<Operation> operations = new ArrayList<>();
        for (Object item : list) {
            operations.add(operationFrom(item));
        }
        return operations;
    }

    private static Operation operationFrom(Object item) {
        if (!(item instanceof Map<?, ?> m)
                || !Profile.RAR_TYPE.equals(m.get("type"))
                || !(m.get("resource") instanceof String resource)
                || !(m.get("action") instanceof String action)) {
            throw new ProtocolException("invalid_authorization_details",
                    "each entry must be a " + Profile.RAR_TYPE + " object with resource and action");
        }
        Map<String, String> params = new LinkedHashMap<>();
        if (m.get("params") instanceof Map<?, ?> p) {
            for (Map.Entry<?, ?> e : p.entrySet()) {
                if (!(e.getKey() instanceof String k) || !(e.getValue() instanceof String v)) {
                    throw new ProtocolException("invalid_authorization_details", "params must be strings");
                }
                params.put(k, v);
            }
        }
        return new Operation(resource, action, params);
    }

    private static String text(Map<String, Object> in, String name) {
        if (in.get(name) instanceof String s && !s.isEmpty()) {
            return s;
        }
        throw new ProtocolException("invalid_request", name + " is required");
    }

    private static byte[] bytes(Map<String, Object> in, String name) {
        try {
            return Base64.getUrlDecoder().decode(text(in, name));
        } catch (IllegalArgumentException e) {
            throw new ProtocolException("invalid_request", name + " is not base64url");
        }
    }

    private static ResponseEntity<String> json(HttpStatus status, Object body) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(JsonOut.write(body));
    }
}
