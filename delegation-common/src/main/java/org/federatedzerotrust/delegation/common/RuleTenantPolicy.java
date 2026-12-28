package org.federatedzerotrust.delegation.common;

import java.util.List;
import java.util.regex.Pattern;

/** Default-deny policy made of allow rules: an actor, an action, a resource pattern and a use limit. */
public final class RuleTenantPolicy implements TenantPolicy {

    /**
     * @param resourcePattern a regular expression that must match the whole resource path
     * @param maxUses uses per session, 0 for unlimited
     */
    public record Rule(String actorId, String action, String resourcePattern, int maxUses) {
    }

    private final List<Rule> rules;

    public RuleTenantPolicy(List<Rule> rules) {
        this.rules = List.copyOf(rules);
    }

    @Override
    public boolean permits(String actorId, Operation operation) {
        return match(actorId, operation) != null;
    }

    @Override
    public int maxUses(String actorId, Operation operation) {
        Rule rule = match(actorId, operation);
        if (rule == null) {
            throw new IllegalArgumentException("no rule allows this operation");
        }
        return rule.maxUses();
    }

    private Rule match(String actorId, Operation operation) {
        return rules.stream().filter(r ->
                r.actorId().equalsIgnoreCase(actorId)
                        && r.action().equals(operation.action())
                        && Pattern.matches(r.resourcePattern(), operation.resource()))
                .findFirst().orElse(null);
    }

    /**
     * The demo policy: sam may read a customer without limit and change a customer's email up to
     * three times in a session (so a failed attempt can be retried). Nothing else.
     */
    public static RuleTenantPolicy demo() {
        return new RuleTenantPolicy(List.of(
                new Rule("sam", "GET", "/api/customers/[^/]+", Grant.UNLIMITED),
                new Rule("sam", "PATCH", "/api/customers/[^/]+/email", 3)));
    }
}
