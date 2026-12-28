package org.federatedzerotrust.delegation.console;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.federatedzerotrust.delegation.common.CanonicalJson;
import org.federatedzerotrust.delegation.common.Operation;
import org.federatedzerotrust.delegation.common.Profile;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/** The console's client for the reference authorization server (this paper's profile). */
@Component
class ReferenceAsClient {

    private static final ParameterizedTypeReference<Map<String, Object>> JSON_OBJECT =
            new ParameterizedTypeReference<>() { };

    /** The answer of the server: the body on success, or the OAuth error code and description. */
    record Result(Map<String, Object> body, String error, String description) {
        boolean ok() {
            return error == null;
        }
    }

    private final RestClient http = RestClient.create();
    private final String baseUrl;
    private final String clientId;
    private final String clientSecret;

    ReferenceAsClient(
            @Value("${as.base-url}") String baseUrl,
            @Value("${as.client-id}") String clientId,
            @Value("${as.client-secret}") String clientSecret) {
        this.baseUrl = baseUrl;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
    }

    /** CIBA-style request for the customer's approval of a list of exact operations, in one approval. */
    Result authorize(String agentToken, String customer, List<Operation> operations) {
        List<String> details = new ArrayList<>();
        for (Operation operation : operations) {
            Map<String, Object> detail = Map.of(
                    "type", Profile.RAR_TYPE,
                    "resource", operation.resource(),
                    "action", operation.action(),
                    "params", operation.params());
            details.add(CanonicalJson.write(detail));
        }
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("login_hint", customer);
        form.add("authorization_details", "[" + String.join(",", details) + "]");
        form.add("actor_token", agentToken);
        return post("/bc-authorize", form);
    }

    Result poll(String agentToken, String authReqId) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "urn:openid:params:grant-type:ciba");
        form.add("auth_req_id", authReqId);
        form.add("actor_token", agentToken);
        return post("/token", form);
    }

    /** RFC 8693 token exchange: the approval token and the agent's token for the delegated token. */
    Result exchange(String agentToken, String approvalToken) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
        form.add("subject_token", approvalToken);
        form.add("subject_token_type", "urn:ietf:params:oauth:token-type:access_token");
        form.add("actor_token", agentToken);
        form.add("actor_token_type", "urn:ietf:params:oauth:token-type:access_token");
        return post("/token", form);
    }

    private Result post(String path, MultiValueMap<String, String> form) {
        ResponseEntity<Map<String, Object>> response = http.post()
                .uri(baseUrl + path)
                .headers(h -> h.setBasicAuth(clientId, clientSecret))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .onStatus(HttpStatusCode::isError, (request, httpResponse) -> { })
                .toEntity(JSON_OBJECT);
        Map<String, Object> body = response.getBody();
        if (response.getStatusCode().is2xxSuccessful() && body != null) {
            return new Result(body, null, null);
        }
        String error = body == null ? "http_" + response.getStatusCode().value() : String.valueOf(body.get("error"));
        String description = body == null ? "" : String.valueOf(body.get("error_description"));
        return new Result(null, error, description);
    }
}
