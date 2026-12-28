package org.federatedzerotrust.delegation.resource;

import java.util.List;
import org.springframework.stereotype.Component;

/**
 * The tenant policy of the demo: which agent may call which operation on a customer's behalf.
 * Default deny. In a real deployment this would come from the tenant's policy store and apply to
 * agent roles or groups, not to single names.
 */
@Component
class DelegationPolicy {

    /** One allowed operation. {@code route} is "" for the customer record or "/email". */
    record Rule(String agent, String method, String route) {
    }

    private final List<Rule> rules = List.of(
            new Rule("sam", "GET", ""),
            new Rule("sam", "PATCH", "/email"));

    boolean allows(String agent, String method, String route) {
        return rules.stream().anyMatch(r ->
                r.agent().equalsIgnoreCase(agent) && r.method().equals(method) && r.route().equals(route));
    }
}
