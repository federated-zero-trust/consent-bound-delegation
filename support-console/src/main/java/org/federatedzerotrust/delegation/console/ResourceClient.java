package org.federatedzerotrust.delegation.console;

import java.util.Map;
import org.federatedzerotrust.delegation.common.CanonicalJson;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** Calls the resource API with a delegated token and returns the answer, including denials. */
@Component
class ResourceClient {

    /** @param body the raw response body, which is the resource server's allow or deny message */
    record Result(int httpStatus, String body) {
    }

    private final RestClient http = RestClient.create();
    private final String baseUrl;

    ResourceClient(@Value("${resource-server.base-url}") String baseUrl) {
        this.baseUrl = baseUrl;
    }

    Result call(String token, String resource, String action, Map<String, String> params) {
        RestClient.RequestBodySpec call = http.method(HttpMethod.valueOf(action.toUpperCase()))
                .uri(baseUrl + resource)
                .headers(h -> h.setBearerAuth(token));
        if (params != null && !params.isEmpty()) {
            call = call.contentType(MediaType.APPLICATION_JSON).body(CanonicalJson.write(params));
        }
        ResponseEntity<String> response = call.retrieve()
                // Keep 401/403 answers: a denial is the point of the demo.
                .onStatus(s -> true, (request, httpResponse) -> { })
                .toEntity(String.class);
        return new Result(response.getStatusCode().value(), response.getBody());
    }
}
