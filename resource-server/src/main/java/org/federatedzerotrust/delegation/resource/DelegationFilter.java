package org.federatedzerotrust.delegation.resource;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.federatedzerotrust.delegation.common.CanonicalJson;
import org.federatedzerotrust.delegation.common.DelegatedTokenValidator;
import org.federatedzerotrust.delegation.common.MiniJson;
import org.federatedzerotrust.delegation.common.Operation;
import org.federatedzerotrust.delegation.common.UseCounter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Decides every call to /api/customers/**, for two kinds of token:
 *
 * <ul>
 *   <li><b>Reference server tokens</b> (issuer = the reference authorization server). Allowed only if
 *       the token is valid, the customer has not ended the approval, the token has both the customer
 *       and the actor, the tenant policy allows the actor, the call is exactly one of the operations
 *       the customer approved, and that operation has uses left.</li>
 *   <li><b>Keycloak tokens</b> (the stock delegation baseline). Allowed if the token is valid, has an
 *       "act" claim, targets its own subject, and the policy allows the actor. Keycloak's token does
 *       not say which operation was approved, so this path cannot check that.</li>
 * </ul>
 */
@Component
class DelegationFilter extends OncePerRequestFilter {

    static final String CUSTOMER_ATTR = "delegation.customer";
    static final String AGENT_ATTR = "delegation.agent";
    static final String MODE_ATTR = "delegation.mode";

    private static final Pattern ROUTE = Pattern.compile("^/api/customers/([^/]+)(/email)?$");
    private static final Logger AUDIT = LoggerFactory.getLogger("audit");

    private final TokenVerifier keycloakTokens;
    private final DelegationPolicy policy;
    private final String asIssuer;
    private final DelegatedTokenValidator boundTokens;
    private final UseCounter uses;
    private final AsRevocations revocations;

    DelegationFilter(
            TokenVerifier keycloakTokens,
            DelegationPolicy policy,
            AsKeys asKeys,
            AsRevocations revocations,
            @Value("${as.issuer}") String asIssuer,
            @Value("${as.audience}") String asAudience) {
        this.keycloakTokens = keycloakTokens;
        this.policy = policy;
        this.asIssuer = asIssuer;
        Clock clock = Clock.systemUTC();
        this.boundTokens = new DelegatedTokenValidator(asIssuer, asAudience, asKeys::find, clock);
        this.uses = new UseCounter(clock);
        this.revocations = revocations;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/customers");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            deny(response, 401, request, "-", null, null, "no bearer token");
            return;
        }
        String jwt = header.substring(7).trim();
        if (asIssuer.equals(unverifiedIssuer(jwt))) {
            checkBound(request, response, chain, jwt);
        } else {
            checkKeycloak(request, response, chain, jwt);
        }
    }

    // ---- reference server tokens ----------------------------------------------------------------

    private void checkBound(HttpServletRequest request, HttpServletResponse response, FilterChain chain, String jwt)
            throws ServletException, IOException {
        String mode = "bound";
        DelegatedTokenValidator.Validated token;
        try {
            token = boundTokens.validate(jwt);
        } catch (IllegalArgumentException e) {
            deny(response, 401, request, mode, null, null, "invalid token: " + e.getMessage());
            return;
        }
        try {
            if (revocations.isRevoked(token.contextHash())) {
                deny(response, 403, request, mode, token.customer(), token.actor(),
                        "the customer ended this approval");
                return;
            }
        } catch (IllegalStateException e) {
            deny(response, 503, request, mode, token.customer(), token.actor(),
                    "cannot confirm that the customer has not ended this approval");
            return;
        }
        String method = request.getMethod();
        String path = request.getRequestURI();
        Matcher m = ROUTE.matcher(path);
        if (!m.matches()) {
            deny(response, 403, request, mode, token.customer(), token.actor(), "unknown route");
            return;
        }
        if (!m.group(1).equalsIgnoreCase(token.customer())) {
            deny(response, 403, request, mode, token.customer(), token.actor(),
                    "token is for customer " + token.customer() + " but the request targets " + m.group(1));
            return;
        }
        String route = m.group(2) == null ? "" : m.group(2);
        if (!policy.allows(token.actor(), method, route)) {
            deny(response, 403, request, mode, token.customer(), token.actor(),
                    "policy: agent " + token.actor() + " may not " + method + " /api/customers/{customer}" + route);
            return;
        }

        HttpServletRequest effective = request;
        Map<String, String> params = Map.of();
        if (!"GET".equals(method) && !"DELETE".equals(method)) {
            byte[] body = request.getInputStream().readAllBytes();
            effective = new CachedBodyRequest(request, body);
            params = flatParams(body);
            if (params == null) {
                deny(response, 400, request, mode, token.customer(), token.actor(),
                        "the body must be a JSON object of string values");
                return;
            }
        }
        String attempted = DelegatedTokenValidator.opHash(new Operation(path, method, params));
        DelegatedTokenValidator.Allowed approved = token.find(attempted);
        if (approved == null) {
            deny(response, 403, request, mode, token.customer(), token.actor(),
                    "this is not one of the operations the customer approved");
            return;
        }
        if (!uses.tryUse(token.jti(), attempted, approved.maxUses(), token.exp())) {
            deny(response, 403, request, mode, token.customer(), token.actor(),
                    "the approved number of uses of this operation is used up");
            return;
        }
        // A use is given back when the API itself fails (5xx), so an outage does not burn the approval.
        boolean giveBack = true;
        try {
            allow(effective, response, chain, mode, token.customer(), token.actor());
            giveBack = response.getStatus() >= 500;
        } finally {
            if (giveBack) {
                uses.release(token.jti(), attempted);
            }
        }
    }

    // ---- Keycloak tokens (baseline) -------------------------------------------------------------

    private void checkKeycloak(HttpServletRequest request, HttpServletResponse response, FilterChain chain, String jwt)
            throws ServletException, IOException {
        String mode = "keycloak";
        JWTClaimsSet claims;
        try {
            claims = keycloakTokens.verify(jwt);
        } catch (Exception e) {
            // The library's message stays in the log. The caller only learns that the token is not valid.
            AUDIT.debug("keycloak token rejected: {}", e.getMessage());
            deny(response, 401, request, mode, null, null, "invalid token");
            return;
        }
        String customer = firstNonBlank(string(claims, "preferred_username"), claims.getSubject());
        Map<String, Object> act = actClaim(claims);
        if (act == null) {
            deny(response, 403, request, mode, customer, null, "not a delegated token: no act claim");
            return;
        }
        String agent = firstNonBlank(str(act.get("preferred_username")), str(act.get("sub")));

        Matcher m = ROUTE.matcher(request.getRequestURI());
        if (!m.matches()) {
            deny(response, 403, request, mode, customer, agent, "unknown route");
            return;
        }
        String target = m.group(1);
        String route = m.group(2) == null ? "" : m.group(2);
        if (!target.equalsIgnoreCase(customer) && !target.equals(claims.getSubject())) {
            deny(response, 403, request, mode, customer, agent,
                    "token is for customer " + customer + " but the request targets " + target);
            return;
        }
        if (!policy.allows(agent, request.getMethod(), route)) {
            deny(response, 403, request, mode, customer, agent,
                    "policy: agent " + agent + " may not " + request.getMethod() + " /api/customers/{customer}" + route);
            return;
        }
        allow(request, response, chain, mode, customer, agent);
    }

    // ---- helpers --------------------------------------------------------------------------------

    private void allow(HttpServletRequest request, HttpServletResponse response, FilterChain chain,
                       String mode, String customer, String agent) throws ServletException, IOException {
        AUDIT.info("ALLOW mode={} {} {} customer={} agent={}", mode, request.getMethod(), request.getRequestURI(),
                customer, agent);
        request.setAttribute(CUSTOMER_ATTR, customer);
        request.setAttribute(AGENT_ATTR, agent);
        request.setAttribute(MODE_ATTR, mode);
        chain.doFilter(request, response);
    }

    /** Reads the issuer without trusting it, only to choose which verification to run. */
    private static String unverifiedIssuer(String jwt) {
        try {
            String[] parts = jwt.split("\\.", -1);
            if (parts.length != 3) {
                return null;
            }
            Object iss = MiniJson.parseObject(
                    new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)).get("iss");
            return iss instanceof String s ? s : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** @return the string values of a flat JSON object, or null if the body is anything else */
    private static Map<String, String> flatParams(byte[] body) {
        if (body.length == 0) {
            return Map.of();
        }
        try {
            Map<String, String> out = new LinkedHashMap<>();
            for (Map.Entry<String, Object> e : MiniJson.parseObject(new String(body, StandardCharsets.UTF_8)).entrySet()) {
                if (!(e.getValue() instanceof String v)) {
                    return null;
                }
                out.put(e.getKey(), v);
            }
            return out;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> actClaim(JWTClaimsSet claims) {
        Object act = claims.getClaim("act");
        return act instanceof Map<?, ?> map ? (Map<String, Object>) map : null;
    }

    private static String string(JWTClaimsSet claims, String name) {
        Object v = claims.getClaim(name);
        return v instanceof String s ? s : null;
    }

    private static String str(Object o) {
        return o instanceof String s ? s : null;
    }

    private static String firstNonBlank(String a, String b) {
        return a != null && !a.isBlank() ? a : b;
    }

    private static void deny(HttpServletResponse response, int status, HttpServletRequest request, String mode,
                             String customer, String agent, String reason) throws IOException {
        AUDIT.info("DENY mode={} {} {} customer={} agent={} reason={}", mode, request.getMethod(),
                request.getRequestURI(), customer, agent, reason);
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(CanonicalJson.write(Map.of("decision", "deny", "mode", mode, "reason", reason)));
    }
}
