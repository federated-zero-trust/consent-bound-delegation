package org.federatedzerotrust.delegation.common;

/** The tenant's own limits: which actor may be delegated which operation at all (P_policy in the paper). */
public interface TenantPolicy {

    boolean permits(String actorId, Operation operation);

    /** How often the operation may be used in one session, or {@link Grant#UNLIMITED}. Set by the tenant. */
    int maxUses(String actorId, Operation operation);
}
