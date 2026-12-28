package org.federatedzerotrust.delegation.approval;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientException;

/**
 * Inbox for the customer. Phase 1a has no customer authentication: anyone who can open the page
 * can approve. Phase 1b replaces the plain button with a passkey assertion over the consent hash.
 */
@RestController
@RequestMapping("/api/pending")
class ApprovalController {

    record DecisionRequest(boolean approve) {
    }

    private final PendingStore store;
    private final KeycloakCallbackClient keycloak;

    ApprovalController(PendingStore store, KeycloakCallbackClient keycloak) {
        this.store = store;
        this.keycloak = keycloak;
    }

    @GetMapping
    List<PendingApproval> list() {
        return store.list();
    }

    @PostMapping("/{id}/decision")
    ResponseEntity<Map<String, String>> decide(@PathVariable String id, @RequestBody DecisionRequest request) {
        Optional<PendingStore.Entry> taken = store.take(id);
        if (taken.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "unknown or already decided"));
        }
        PendingStore.Entry entry = taken.get();

        if (request.approve() && !entry.view().bindingOk()) {
            // Refuse to approve something whose short code does not match its content.
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("error", "binding message does not match the consent context"));
        }

        String status = request.approve() ? "SUCCEED" : "CANCELLED";
        try {
            keycloak.send(entry.bearerToken(), status);
        } catch (RestClientException e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of("error", "Keycloak callback failed: " + e.getMessage()));
        }
        return ResponseEntity.ok(Map.of("result", status));
    }
}
