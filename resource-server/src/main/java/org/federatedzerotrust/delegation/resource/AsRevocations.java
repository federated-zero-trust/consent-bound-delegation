package org.federatedzerotrust.delegation.resource;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.federatedzerotrust.delegation.common.MiniJson;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Asks the authorization server which approvals the customer has ended, so a session stops when the
 * customer says so and not only when its token expires. The list is cached for a short time, so a
 * revocation reaches this resource server within about two seconds.
 *
 * <p>If the list cannot be fetched, the answer is "unknown" and the caller must refuse the request.
 */
@Component
class AsRevocations {

    private static final long MAX_AGE_MILLIS = 2_000;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final String uri;
    private volatile Set<String> revoked = Set.of();
    private volatile long fetchedAtMillis;

    AsRevocations(@Value("${as.revocations-uri}") String uri) {
        this.uri = uri;
    }

    /** @throws IllegalStateException when the revocation list cannot be fetched or read */
    boolean isRevoked(String contextHash) {
        if (System.currentTimeMillis() - fetchedAtMillis > MAX_AGE_MILLIS) {
            refresh();
        }
        return revoked.contains(contextHash);
    }

    private synchronized void refresh() {
        if (System.currentTimeMillis() - fetchedAtMillis <= MAX_AGE_MILLIS) {
            return;
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(uri)).timeout(Duration.ofSeconds(2)).GET().build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new IllegalStateException("revocation list returned " + response.statusCode());
            }
            Set<String> fresh = new HashSet<>();
            if (MiniJson.parseObject(response.body()).get("revoked_ch") instanceof List<?> list) {
                for (Object o : list) {
                    if (o instanceof String s) {
                        fresh.add(s);
                    }
                }
            }
            revoked = fresh;
            fetchedAtMillis = System.currentTimeMillis();
        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException("revocation list not available", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("revocation list not available", e);
        }
    }
}
