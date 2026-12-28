package org.federatedzerotrust.delegation.approval;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.federatedzerotrust.delegation.common.ConsentContext;
import org.springframework.stereotype.Component;

/** In-memory list of approval requests waiting for the customer. Demo only: lost on restart. */
@Component
class PendingStore {

    /** A pending request plus the bearer token Keycloak needs back with the decision. */
    record Entry(PendingApproval view, String bearerToken) {
    }

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();

    PendingApproval add(String bindingMessage, String consentContext, String bearerToken) {
        boolean bindingOk = consentContext != null
                && bindingMessage != null
                && ConsentContext.shortCodeOf(consentContext).equals(bindingMessage);
        PendingApproval view = new PendingApproval(
                UUID.randomUUID().toString(),
                bindingMessage,
                consentContext,
                bindingOk,
                Instant.now().toString());
        entries.put(view.id(), new Entry(view, bearerToken));
        return view;
    }

    List<PendingApproval> list() {
        return entries.values().stream()
                .map(Entry::view)
                .sorted(Comparator.comparing(PendingApproval::receivedAt))
                .toList();
    }

    /** Removes and returns the entry, so a request can only be decided once. */
    Optional<Entry> take(String id) {
        return Optional.ofNullable(entries.remove(id));
    }
}
