package org.federatedzerotrust.delegation.console;

import jakarta.servlet.http.HttpSession;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.federatedzerotrust.delegation.common.ConsentContext;
import org.federatedzerotrust.delegation.common.ConsentTransport;
import org.federatedzerotrust.delegation.common.Operation;
import org.springframework.beans.factory.annotation.Value;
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
 * The agent's side of the demo:
 * 1. the signed-in agent picks a customer and an operation, which starts a CIBA request;
 * 2. after the customer approves, the console gets the customer's token and exchanges it, together
 *    with the agent's token, for a delegated token (sub = customer, act = agent);
 * 3. the agent calls the resource API with the delegated token.
 */
@RestController
@RequestMapping("/api/delegations")
class DelegationController {

    record StartRequest(String customer, String resource, String action, Map<String, String> params) {
    }

    record ActRequest(String resource, String action, Map<String, String> params) {
    }

    /** What the agent asked the customer to approve. */
    record Pending(String agent, String customer, String resource, String action, Map<String, String> params) {
    }

    private final CibaClient ciba;
    private final boolean delegationEnabled;
    private final ResourceClient resource;

    private final Map<String, Pending> pending = new ConcurrentHashMap<>();
    /** Final view per auth_req_id. A successful CIBA poll consumes the grant, so keep the result. */
    private final Map<String, Map<String, Object>> results = new ConcurrentHashMap<>();
    /** Delegated tokens stay on the server. The page only sees decoded claims. */
    private final Map<String, String> delegatedTokens = new ConcurrentHashMap<>();

    DelegationController(
            CibaClient ciba,
            @Value("${keycloak.delegation.enabled:true}") boolean delegationEnabled,
            ResourceClient resource) {
        this.ciba = ciba;
        this.delegationEnabled = delegationEnabled;
        this.resource = resource;
    }

    @PostMapping
    ResponseEntity<Map<String, Object>> start(@RequestBody StartRequest req, HttpSession session) {
        String agent = AgentSession.name(session);
        if (agent == null) {
            return error(HttpStatus.UNAUTHORIZED, "Sign in as an agent first.");
        }
        if (isBlank(req.customer()) || isBlank(req.resource()) || isBlank(req.action())) {
            return error(HttpStatus.BAD_REQUEST, "customer, resource and action are required");
        }
        long now = Instant.now().getEpochSecond();
        ConsentContext context = new ConsentContext(
                req.customer(),
                agent,
                new Operation(req.resource(), req.action(), req.params() == null ? Map.of() : req.params()),
                UUID.randomUUID().toString(),
                now,
                now + 300);
        String canonical = context.canonicalJson();
        Map<String, String> transport;
        try {
            transport = ConsentTransport.encode(canonical);
        } catch (IllegalArgumentException e) {
            return error(HttpStatus.BAD_REQUEST, e.getMessage());
        }
        // Keycloak's delegation scope puts "may_act" (naming the agent) into the customer's token.
        String scope = delegationEnabled ? "openid delegation:user:" + agent : "openid";
        try {
            CibaClient.Started started = ciba.start(req.customer(), context.shortCode(), scope, transport);
            pending.put(started.authReqId(), new Pending(agent, req.customer(), req.resource(), req.action(),
                    req.params() == null ? Map.of() : req.params()));
            return ResponseEntity.ok(Map.of(
                    "authReqId", started.authReqId(),
                    "bindingMessage", context.shortCode(),
                    "expiresIn", started.expiresIn(),
                    "interval", started.interval(),
                    "consentContext", canonical,
                    "scope", scope));
        } catch (IllegalStateException | RestClientException e) {
            return error(HttpStatus.BAD_GATEWAY, String.valueOf(e.getMessage()));
        }
    }

    @GetMapping("/{authReqId}")
    ResponseEntity<Map<String, Object>> status(@PathVariable String authReqId, HttpSession session) {
        Pending p = owned(authReqId, session);
        if (p == null) {
            return error(HttpStatus.NOT_FOUND, "Unknown request for this agent.");
        }
        Map<String, Object> known = results.get(authReqId);
        if (known != null) {
            return ResponseEntity.ok(known);
        }
        try {
            CibaClient.Poll poll = ciba.poll(authReqId);
            if ("pending".equals(poll.status())) {
                return ResponseEntity.ok(Map.of("status", "pending"));
            }
            Map<String, Object> view = "approved".equals(poll.status())
                    ? approvedView(authReqId, poll.tokens(), session)
                    : failureView(poll);
            results.put(authReqId, view);
            return ResponseEntity.ok(view);
        } catch (IllegalStateException | RestClientException e) {
            return error(HttpStatus.BAD_GATEWAY, String.valueOf(e.getMessage()));
        }
    }

    /**
     * The agent calls the resource API with the delegated token. The call can differ from what the
     * customer approved: the resource server's policy is what allows or denies it.
     */
    @PostMapping("/{authReqId}/act")
    ResponseEntity<Map<String, Object>> act(
            @PathVariable String authReqId, @RequestBody ActRequest req, HttpSession session) {
        Pending p = owned(authReqId, session);
        String token = delegatedTokens.get(authReqId);
        if (p == null || token == null) {
            return error(HttpStatus.CONFLICT, "No delegated token for this request yet.");
        }
        if (isBlank(req.resource()) || isBlank(req.action()) || !req.resource().startsWith("/api/")) {
            return error(HttpStatus.BAD_REQUEST, "resource must start with /api/ and action is required");
        }
        try {
            ResourceClient.Result r = resource.call(token, req.resource(), req.action(), req.params());
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("httpStatus", r.httpStatus());
            view.put("body", r.body());
            return ResponseEntity.ok(view);
        } catch (RestClientException e) {
            return error(HttpStatus.BAD_GATEWAY, "Resource API not reachable: " + e.getMessage());
        }
    }

    /** Claims are for display only. The raw tokens stay on the server. */
    private Map<String, Object> approvedView(String authReqId, Map<String, Object> tokens, HttpSession session) {
        String accessToken = str(tokens.get("access_token"));
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("status", "approved");
        view.put("accessTokenClaims", JwtPayload.decode(accessToken));
        view.put("delegation", delegation(authReqId, accessToken, session));
        return view;
    }

    private Map<String, Object> delegation(String authReqId, String subjectToken, HttpSession session) {
        if (!delegationEnabled) {
            return Map.of("status", "disabled");
        }
        String agentToken = AgentSession.token(session);
        if (agentToken == null) {
            return Map.of("status", "failed", "error", "The agent is no longer signed in.");
        }
        CibaClient.TokenResult exchanged = ciba.exchange(subjectToken, agentToken);
        if (!exchanged.ok()) {
            return Map.of("status", "failed", "error", "Token exchange failed: " + exchanged.error());
        }
        String delegated = str(exchanged.body().get("access_token"));
        delegatedTokens.put(authReqId, delegated);
        String claims = JwtPayload.decode(delegated);
        return Map.of("status", "issued", "claims", claims == null ? "{}" : claims);
    }

    private Pending owned(String authReqId, HttpSession session) {
        Pending p = pending.get(authReqId);
        String agent = AgentSession.name(session);
        return p != null && agent != null && agent.equals(p.agent()) ? p : null;
    }

    private static Map<String, Object> failureView(CibaClient.Poll poll) {
        return poll.detail() == null
                ? Map.of("status", poll.status())
                : Map.of("status", poll.status(), "detail", poll.detail());
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", String.valueOf(message)));
    }

    private static String str(Object value) {
        return value == null ? null : value.toString();
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
