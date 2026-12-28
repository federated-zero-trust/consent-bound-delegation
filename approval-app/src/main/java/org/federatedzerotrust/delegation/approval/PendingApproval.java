package org.federatedzerotrust.delegation.approval;

/**
 * What the customer sees on the approval device.
 *
 * @param id           local id of this pending request
 * @param bindingMessage short code that Keycloak forwards and the agent can read aloud
 * @param consentContext canonical JSON of the exact operation to approve
 * @param bindingOk    true when the short code is really derived from the consent context
 * @param receivedAt   ISO-8601 timestamp
 */
public record PendingApproval(
        String id,
        String bindingMessage,
        String consentContext,
        boolean bindingOk,
        String receivedAt) {
}
