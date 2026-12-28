package org.federatedzerotrust.delegation.common;

import java.util.Objects;

/** The authenticated person who will act, as established by the identity provider before the request. */
public record Actor(String id, String clientId) {

    public Actor {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(clientId, "clientId");
    }
}
