package org.federatedzerotrust.delegation.common;

import java.security.PublicKey;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * What a resource server runs on a delegated token issued by the reference authorization server:
 * signature, issuer, audience, lifetime, and the presence of both people (sub and act). The caller
 * then looks up the hash of the operation that is actually being attempted with
 * {@link Validated#find(String)}. Without that lookup the token would not be bound to the approved
 * operations.
 */
public final class DelegatedTokenValidator {

    /** One approved operation: its hash and how many times it may be used in the session. */
    public record Allowed(String opHash, int maxUses) {
    }

    /** @param ops the operations the customer approved */
    public record Validated(String customer, String actor, List<Allowed> ops, String contextHash, String jti,
                            long exp) {

        /** @return the approved operation with this hash, or null when the customer did not approve it */
        public Allowed find(String opHash) {
            return ops.stream().filter(a -> a.opHash().equals(opHash)).findFirst().orElse(null);
        }
    }

    private final String issuer;
    private final String audience;
    private final Function<String, PublicKey> keys;
    private final Clock clock;

    public DelegatedTokenValidator(String issuer, String audience, Function<String, PublicKey> keys, Clock clock) {
        this.issuer = issuer;
        this.audience = audience;
        this.keys = keys;
        this.clock = clock;
    }

    /** @throws IllegalArgumentException with a reason for the log if the token is not acceptable */
    public Validated validate(String jwt) {
        Jwt.Parsed parsed = Jwt.verify(jwt, keys);
        if (!"at+jwt".equals(parsed.header().get("typ"))) {
            throw new IllegalArgumentException("not a delegated access token");
        }
        Map<String, Object> c = parsed.claims();
        if (!issuer.equals(c.get("iss"))) {
            throw new IllegalArgumentException("wrong issuer");
        }
        if (!audience.equals(c.get("aud"))) {
            throw new IllegalArgumentException("wrong audience");
        }
        long exp = number(c.get("exp"), "exp");
        long iat = number(c.get("iat"), "iat");
        long now = clock.instant().getEpochSecond();
        if (now >= exp) {
            throw new IllegalArgumentException("token expired");
        }
        if (iat > now + 5) {
            throw new IllegalArgumentException("token issued in the future");
        }
        String customer = string(c.get("sub"), "sub");
        Object act = c.get("act");
        if (!(act instanceof Map<?, ?> actMap) || !(actMap.get("sub") instanceof String actor) || actor.isBlank()) {
            throw new IllegalArgumentException("no actor: not a delegated token");
        }
        return new Validated(customer, actor, ops(c.get("ops")),
                string(c.get("ch"), "ch"), string(c.get("jti"), "jti"), exp);
    }

    /** The hash that a resource server computes for the operation it is about to perform. */
    public static String opHash(Operation operation) {
        return ConsentContext.hashOf(operation.canonicalJson());
    }

    private static List<Allowed> ops(Object o) {
        if (!(o instanceof List<?> list) || list.isEmpty()) {
            throw new IllegalArgumentException("missing ops");
        }
        List<Allowed> out = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)) {
                throw new IllegalArgumentException("bad ops entry");
            }
            long max = number(m.get("max_uses"), "max_uses");
            if (max < 0 || max > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("bad max_uses");
            }
            out.add(new Allowed(string(m.get("op_hash"), "op_hash"), (int) max));
        }
        return List.copyOf(out);
    }

    private static long number(Object o, String name) {
        if (o instanceof Long l) {
            return l;
        }
        throw new IllegalArgumentException("missing " + name);
    }

    private static String string(Object o, String name) {
        if (o instanceof String s && !s.isBlank()) {
            return s;
        }
        throw new IllegalArgumentException("missing " + name);
    }
}
