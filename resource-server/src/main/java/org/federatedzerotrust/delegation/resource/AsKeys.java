package org.federatedzerotrust.delegation.resource;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.federatedzerotrust.delegation.common.Es256;
import org.federatedzerotrust.delegation.common.MiniJson;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** The reference authorization server's public keys, fetched from its key set and cached. */
@Component
class AsKeys {

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    private final String jwksUri;
    private volatile Map<String, PublicKey> keys = Map.of();
    private volatile long fetchedAtMillis;

    AsKeys(@Value("${as.jwks-uri}") String jwksUri) {
        this.jwksUri = jwksUri;
    }

    /** @return the key for this key id, or null. An unknown id triggers at most one refresh per 5 seconds. */
    PublicKey find(String kid) {
        PublicKey key = keys.get(kid);
        if (key == null && System.currentTimeMillis() - fetchedAtMillis > 5_000) {
            refresh();
            key = keys.get(kid);
        }
        return key;
    }

    private synchronized void refresh() {
        fetchedAtMillis = System.currentTimeMillis();
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(jwksUri)).timeout(Duration.ofSeconds(3)).GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                return;
            }
            Map<String, PublicKey> fresh = new HashMap<>();
            Object list = MiniJson.parseObject(response.body()).get("keys");
            if (list instanceof List<?> jwks) {
                for (Object o : jwks) {
                    if (o instanceof Map<?, ?> m && m.get("kid") instanceof String kid) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> jwk = (Map<String, Object>) m;
                        fresh.put(kid, Es256.fromJwk(jwk));
                    }
                }
            }
            keys = fresh;
        } catch (IOException | IllegalArgumentException e) {
            // keep the old keys; the next unknown key id retries after the pause
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
