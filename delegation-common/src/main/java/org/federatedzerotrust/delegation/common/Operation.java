package org.federatedzerotrust.delegation.common;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One concrete operation on one resource, for example {@code PATCH /customers/42/email}.
 *
 * <p>This is the simple, flat form used by the first demo. The typed operation algebra from the
 * paper (segment-aware matching, meet table, typed parameters) comes in a later phase.
 */
public record Operation(String resource, String action, Map<String, String> params) {

    public Operation {
        Objects.requireNonNull(resource, "resource");
        Objects.requireNonNull(action, "action");
        params = params == null ? Map.of() : Map.copyOf(params);
    }

    /** Canonical JSON form of this operation (sorted keys, no whitespace). */
    public String canonicalJson() {
        return CanonicalJson.write(toMap());
    }

    Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("resource", resource);
        m.put("action", action);
        m.put("params", params);
        return m;
    }
}
