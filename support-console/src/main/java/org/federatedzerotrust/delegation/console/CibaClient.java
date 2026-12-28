package org.federatedzerotrust.delegation.console;

import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/** Minimal Keycloak client: CIBA (poll mode), the agent's authorization code login, and token exchange. */
@Component
class CibaClient {

    private static final ParameterizedTypeReference<Map<String, Object>> JSON_OBJECT =
            new ParameterizedTypeReference<>() { };

    static final String CIBA_GRANT_TYPE = "urn:openid:params:grant-type:ciba";
    static final String TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
    static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    /** Result of a successful backchannel authentication request. */
    record Started(String authReqId, long expiresIn, long interval) {
    }

    /**
     * Result of polling the token endpoint once.
     *
     * @param status one of pending, approved, denied, expired, error
     * @param tokens the raw token response when approved (kept server side), otherwise null
     * @param detail the Keycloak error code, if any
     */
    record Poll(String status, Map<String, Object> tokens, String detail) {
    }

    /** Result of any other token endpoint call: either the response body or an error text. */
    record TokenResult(Map<String, Object> body, String error) {
        boolean ok() {
            return error == null;
        }
    }

    private final RestClient http = RestClient.create();
    private final String issuer;
    private final String clientId;
    private final String clientSecret;
    private final String actorClientId;
    private volatile Map<String, Object> discovery;

    CibaClient(
            @Value("${keycloak.base-url}") String baseUrl,
            @Value("${keycloak.realm}") String realm,
            @Value("${keycloak.client-id}") String clientId,
            @Value("${keycloak.client-secret}") String clientSecret,
            @Value("${keycloak.delegation.actor-client-id:agent-login}") String actorClientId) {
        this.actorClientId = actorClientId;
        this.issuer = baseUrl + "/realms/" + realm;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
    }

    Started start(String loginHint, String bindingMessage, String scope, Map<String, String> extraParams) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("scope", scope);
        form.add("login_hint", loginHint);
        form.add("binding_message", bindingMessage);
        // Keycloak forwards unknown request parameters to the approval device unchanged,
        // but only up to 5 parameters of at most 200 characters each.
        extraParams.forEach(form::add);

        ResponseEntity<Map<String, Object>> response = post(endpoint("backchannel_authentication_endpoint"), form);
        Map<String, Object> body = response.getBody();
        if (response.getStatusCode().value() != HttpStatus.OK.value() || body == null) {
            throw new IllegalStateException("CIBA request failed: " + response.getStatusCode() + " " + body);
        }
        return new Started(
                String.valueOf(body.get("auth_req_id")),
                number(body.get("expires_in"), 120),
                number(body.get("interval"), 5));
    }

    Poll poll(String authReqId) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", CIBA_GRANT_TYPE);
        form.add("auth_req_id", authReqId);

        ResponseEntity<Map<String, Object>> response = post(endpoint("token_endpoint"), form);
        Map<String, Object> body = response.getBody();
        if (response.getStatusCode().is2xxSuccessful()) {
            return new Poll("approved", body, null);
        }
        String error = body == null ? "unknown" : String.valueOf(body.get("error"));
        return switch (error) {
            case "authorization_pending", "slow_down" -> new Poll("pending", null, error);
            case "access_denied" -> new Poll("denied", null, error);
            case "expired_token" -> new Poll("expired", null, error);
            default -> new Poll("error", null, error);
        };
    }

    String authorizationEndpoint() {
        return endpoint("authorization_endpoint");
    }

    /** The public client the agent signs in with (it must not require consent). */
    String agentClientId() {
        return actorClientId;
    }

    /** Authorization code (PKCE) exchange for the agent's own access token. */
    TokenResult codeExchange(String code, String codeVerifier, String redirectUri) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", redirectUri);
        form.add("code_verifier", codeVerifier);
        // Public client, so no client secret. It is a separate client from the console's CIBA client,
        // because that one requires consent for the delegation scope.
        form.add("client_id", actorClientId);
        ResponseEntity<Map<String, Object>> response = http.post()
                .uri(endpoint("token_endpoint"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .onStatus(HttpStatusCode::isError, (request, httpResponse) -> { })
                .toEntity(JSON_OBJECT);
        return toResult(response);
    }

    /** RFC 8693 token exchange with an actor token (Keycloak token exchange delegation). */
    TokenResult exchange(String subjectToken, String actorToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", TOKEN_EXCHANGE_GRANT_TYPE);
        form.add("subject_token", subjectToken);
        form.add("subject_token_type", ACCESS_TOKEN_TYPE);
        form.add("actor_token", actorToken);
        form.add("actor_token_type", ACCESS_TOKEN_TYPE);
        form.add("requested_token_type", ACCESS_TOKEN_TYPE);
        return tokenCall(form);
    }

    private TokenResult tokenCall(MultiValueMap<String, String> form) {
        return toResult(post(endpoint("token_endpoint"), form));
    }

    private static TokenResult toResult(ResponseEntity<Map<String, Object>> response) {
        Map<String, Object> body = response.getBody();
        if (response.getStatusCode().is2xxSuccessful() && body != null) {
            return new TokenResult(body, null);
        }
        String error = body == null
                ? String.valueOf(response.getStatusCode())
                : body.get("error") + ": " + body.get("error_description");
        return new TokenResult(null, error);
    }

    private ResponseEntity<Map<String, Object>> post(String url, MultiValueMap<String, String> form) {
        return http.post()
                .uri(url)
                .headers(h -> h.setBasicAuth(clientId, clientSecret))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                // Keep 4xx/5xx answers: CIBA reports "pending" and "denied" as 400 responses.
                .onStatus(HttpStatusCode::isError, (request, httpResponse) -> { })
                .toEntity(JSON_OBJECT);
    }

    private String endpoint(String name) {
        Map<String, Object> d = discovery;
        if (d == null) {
            d = http.get()
                    .uri(issuer + "/.well-known/openid-configuration")
                    .retrieve()
                    .body(JSON_OBJECT);
            discovery = d;
        }
        Object value = d == null ? null : d.get(name);
        if (value == null) {
            throw new IllegalStateException("Keycloak discovery document has no '" + name + "'. "
                    + "Is the CIBA grant enabled for the realm?");
        }
        return value.toString();
    }

    private static long number(Object value, long fallback) {
        return value instanceof Number n ? n.longValue() : fallback;
    }
}
