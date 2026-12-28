package org.federatedzerotrust.delegation.console;

import jakarta.servlet.http.HttpSession;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.federatedzerotrust.delegation.common.Operation;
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
 * The same story as {@link DelegationController}, but with the reference authorization server of
 * this paper: the customer approves a list of operations at once with a passkey, and the session
 * token names exactly those operations.
 */
@RestController
@RequestMapping("/api/bound")
class BoundDelegationController {

    record OperationRequest(String resource, String action, Map<String, String> params) {
    }

    /** One approval request for a whole list of operations. */
    record StartRequest(String customer, List<OperationRequest> operations) {
    }

    record ActRequest(String resource, String action, Map<String, String> params) {
    }

    private final ReferenceAsClient as;
    private final ResourceClient resource;

    private final Map<String, String> agentByRequest = new ConcurrentHashMap<>();
    private final Map<String, Map<String, Object>> results = new ConcurrentHashMap<>();
    private final Map<String, String> delegatedTokens = new ConcurrentHashMap<>();

    BoundDelegationController(ReferenceAsClient as, ResourceClient resource) {
        this.as = as;
        this.resource = resource;
    }

    @PostMapping
    ResponseEntity<Map<String, Object>> start(@RequestBody StartRequest req, HttpSession session) {
        String agent = AgentSession.name(session);
        if (agent == null) {
            return error(HttpStatus.UNAUTHORIZED, "Sign in as an agent first.");
        }
        if (isBlank(req.customer()) || req.operations() == null || req.operations().isEmpty()) {
            return error(HttpStatus.BAD_REQUEST, "customer and at least one operation are required");
        }
        List<Operation> operations = new ArrayList<>();
        for (OperationRequest o : req.operations()) {
            if (o == null || isBlank(o.resource()) || isBlank(o.action())) {
                return error(HttpStatus.BAD_REQUEST, "every operation needs a resource and an action");
            }
            operations.add(new Operation(o.resource(), o.action(), o.params()));
        }
        try {
            ReferenceAsClient.Result r = as.authorize(AgentSession.token(session), req.customer(), operations);
            if (!r.ok()) {
                return error(HttpStatus.BAD_REQUEST, r.error() + ": " + r.description());
            }
            String id = String.valueOf(r.body().get("auth_req_id"));
            agentByRequest.put(id, agent);
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("authReqId", id);
            view.put("bindingMessage", r.body().get("binding_message"));
            view.put("expiresIn", r.body().get("expires_in"));
            view.put("interval", r.body().get("interval"));
            view.put("consentContext", r.body().get("consent_context"));
            return ResponseEntity.ok(view);
        } catch (RestClientException e) {
            return error(HttpStatus.BAD_GATEWAY, "Authorization server not reachable: " + e.getMessage());
        }
    }

    @GetMapping("/{authReqId}")
    ResponseEntity<Map<String, Object>> status(@PathVariable String authReqId, HttpSession session) {
        if (!owned(authReqId, session)) {
            return error(HttpStatus.NOT_FOUND, "Unknown request for this agent.");
        }
        Map<String, Object> known = results.get(authReqId);
        if (known != null) {
            return ResponseEntity.ok(known);
        }
        String agentToken = AgentSession.token(session);
        try {
            ReferenceAsClient.Result poll = as.poll(agentToken, authReqId);
            if (!poll.ok()) {
                return switch (poll.error()) {
                    case "authorization_pending" -> ResponseEntity.ok(Map.of("status", "pending"));
                    case "expired_token" -> remember(authReqId, Map.of("status", "expired"));
                    case "access_denied" -> remember(authReqId, Map.of("status", "declined"));
                    default -> remember(authReqId, Map.of("status", "error", "detail", poll.error()));
                };
            }
            String approvalToken = String.valueOf(poll.body().get("access_token"));
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("status", "approved");
            view.put("accessTokenClaims", JwtPayload.decode(approvalToken));
            view.put("delegation", delegation(authReqId, agentToken, approvalToken));
            return remember(authReqId, view);
        } catch (RestClientException e) {
            return error(HttpStatus.BAD_GATEWAY, "Authorization server not reachable: " + e.getMessage());
        }
    }

    /** The agent calls the resource API. The resource server accepts only the approved operation. */
    @PostMapping("/{authReqId}/act")
    ResponseEntity<Map<String, Object>> act(
            @PathVariable String authReqId, @RequestBody ActRequest req, HttpSession session) {
        String token = delegatedTokens.get(authReqId);
        if (!owned(authReqId, session) || token == null) {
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

    private Map<String, Object> delegation(String authReqId, String agentToken, String approvalToken) {
        ReferenceAsClient.Result exchanged = as.exchange(agentToken, approvalToken);
        if (!exchanged.ok()) {
            return Map.of("status", "failed", "error",
                    "Token exchange failed: " + exchanged.error() + ": " + exchanged.description());
        }
        String delegated = String.valueOf(exchanged.body().get("access_token"));
        delegatedTokens.put(authReqId, delegated);
        String claims = JwtPayload.decode(delegated);
        return Map.of("status", "issued", "claims", claims == null ? "{}" : claims);
    }

    private ResponseEntity<Map<String, Object>> remember(String authReqId, Map<String, Object> view) {
        results.put(authReqId, view);
        return ResponseEntity.ok(view);
    }

    private boolean owned(String authReqId, HttpSession session) {
        String agent = AgentSession.name(session);
        return agent != null && agent.equals(agentByRequest.get(authReqId));
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", String.valueOf(message)));
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
