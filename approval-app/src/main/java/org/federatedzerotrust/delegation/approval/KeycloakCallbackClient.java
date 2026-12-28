package org.federatedzerotrust.delegation.approval;

import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** Reports the customer's decision back to Keycloak's CIBA callback endpoint. */
@Component
class KeycloakCallbackClient {

    private final RestClient http = RestClient.create();
    private final String callbackUrl;

    KeycloakCallbackClient(@Value("${keycloak.ciba-callback-url}") String callbackUrl) {
        this.callbackUrl = callbackUrl;
    }

    /**
     * @param bearerToken the token Keycloak sent with the original channel request
     * @param status      SUCCEED, CANCELLED or UNAUTHORIZED
     */
    void send(String bearerToken, String status) {
        http.post()
                .uri(callbackUrl)
                .contentType(MediaType.APPLICATION_JSON)
                .headers(h -> h.setBearerAuth(bearerToken))
                .body(Map.of("status", status))
                .retrieve()
                .toBodilessEntity();
    }
}
