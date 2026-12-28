package org.federatedzerotrust.delegation.approval;

import java.util.Map;
import org.federatedzerotrust.delegation.common.ConsentTransport;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * The "authentication channel" endpoint that Keycloak calls when the support console starts a
 * CIBA request. Keycloak expects HTTP 201 when the request was accepted.
 */
@RestController
class ChannelController {

    private final PendingStore store;

    ChannelController(PendingStore store) {
        this.store = store;
    }

    @PostMapping("/channel/authenticate")
    ResponseEntity<Void> authenticate(
            @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
            @RequestBody Map<String, Object> body) {
        String token = authorization.regionMatches(true, 0, "Bearer ", 0, 7)
                ? authorization.substring(7)
                : authorization;
        // The consent context arrives as base64url parts (cc_0, cc_1, ...): see ConsentTransport.
        String consentContext = ConsentTransport.decode(body).orElse(null);
        store.add(asString(body.get("binding_message")), consentContext, token);
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }

    private static String asString(Object value) {
        return value == null ? null : value.toString();
    }
}
