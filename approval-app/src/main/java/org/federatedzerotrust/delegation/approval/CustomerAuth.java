package org.federatedzerotrust.delegation.approval;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import org.federatedzerotrust.delegation.common.MiniJson;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Signs the customer in to Keycloak (authorization code with PKCE) on their own device. The access
 * token is kept in the server-side session and sent to the authorization server on every call, which
 * is how the authorization server knows which customer is using this device.
 */
@Component
class CustomerAuth {

    /** @param accessToken the Keycloak access token, @param expiresAt epoch seconds */
    record Tokens(String accessToken, String refreshToken, long expiresAt) {
    }

    private static final ParameterizedTypeReference<Map<String, Object>> JSON_OBJECT = new ParameterizedTypeReference<>() { };
    private static final SecureRandom RANDOM = new SecureRandom();

    private final RestClient http = RestClient.create();
    private final String issuer;
    private final String clientId;
    private final String redirectUri;

    CustomerAuth(
            @Value("${keycloak.issuer}") String issuer,
            @Value("${keycloak.customer-client-id}") String clientId,
            @Value("${customer.base-url}") String baseUrl) {
        this.issuer = issuer;
        this.clientId = clientId;
        this.redirectUri = baseUrl + "/customer/callback";
    }

    static String randomString() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    String loginUrl(String state, String verifier) {
        return issuer + "/protocol/openid-connect/auth"
                + "?client_id=" + enc(clientId)
                + "&response_type=code"
                + "&scope=openid"
                // Always ask for credentials: Keycloak may still hold another person's sign-in in this browser.
                + "&prompt=login"
                + "&redirect_uri=" + enc(redirectUri)
                + "&state=" + enc(state)
                + "&code_challenge=" + enc(challenge(verifier))
                + "&code_challenge_method=S256";
    }

    /** @return the tokens, or null if Keycloak refused */
    Tokens exchangeCode(String code, String verifier) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", redirectUri);
        form.add("code_verifier", verifier);
        form.add("client_id", clientId);
        return tokenCall(form);
    }

    /** @return fresh tokens, or null when the refresh token is no longer valid */
    Tokens refresh(String refreshToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("refresh_token", refreshToken);
        form.add("client_id", clientId);
        return tokenCall(form);
    }

    /** Reads the user name for display. The authorization server verifies the token itself. */
    static String userName(String accessToken) {
        try {
            String[] parts = accessToken.split("\\.", -1);
            Object name = MiniJson.parseObject(
                    new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)).get("preferred_username");
            return name instanceof String s ? s : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Tokens tokenCall(MultiValueMap<String, String> form) {
        try {
            Map<String, Object> body = http.post()
                    .uri(issuer + "/protocol/openid-connect/token")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .onStatus(HttpStatusCode::isError, (request, response) -> { })
                    .body(JSON_OBJECT);
            if (body == null || !(body.get("access_token") instanceof String access)) {
                return null;
            }
            long lifetime = body.get("expires_in") instanceof Number n ? n.longValue() : 60;
            String refresh = body.get("refresh_token") instanceof String r ? r : null;
            return new Tokens(access, refresh, System.currentTimeMillis() / 1000 + lifetime);
        } catch (RestClientException e) {
            return null;
        }
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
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
