package org.federatedzerotrust.delegation.common;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One operation the customer approves, with how many times the agent may perform it during the
 * session. The tenant policy sets the limit, not the agent: reading a profile can be repeated freely,
 * a destructive action can be limited to one use.
 *
 * @param maxUses 0 means unlimited during the session, otherwise the number of authorized attempts
 */
public record Grant(Operation operation, int maxUses) {

    public static final int UNLIMITED = 0;

    public Grant {
        Objects.requireNonNull(operation, "operation");
        if (maxUses < 0) {
            throw new IllegalArgumentException("maxUses must not be negative");
        }
    }

    Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", operation.toMap());
        m.put("max_uses", maxUses);
        return m;
    }
}
