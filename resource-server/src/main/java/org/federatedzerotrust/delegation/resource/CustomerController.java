package org.federatedzerotrust.delegation.resource;

import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Demo customer data. Access is decided by {@link DelegationFilter} before these methods run. */
@RestController
class CustomerController {

    record EmailChange(String email) {
    }

    private final Map<String, String> emails = new ConcurrentHashMap<>(Map.of(
            "alice", "alice@test.com",
            "bob", "bob@test.com"));

    @GetMapping("/api/customers/{customer}")
    Map<String, Object> read(@PathVariable String customer, HttpServletRequest request) {
        Map<String, Object> body = base(request);
        body.put("customer", customer);
        body.put("email", emails.getOrDefault(customer.toLowerCase(), "(unknown)"));
        return body;
    }

    @PatchMapping("/api/customers/{customer}/email")
    ResponseEntity<Map<String, Object>> changeEmail(
            @PathVariable String customer, @RequestBody EmailChange change, HttpServletRequest request) {
        if (change == null || change.email() == null || !change.email().contains("@")) {
            return ResponseEntity.badRequest().body(Map.of("error", "a valid email is required"));
        }
        emails.put(customer.toLowerCase(), change.email());
        Map<String, Object> body = base(request);
        body.put("customer", customer);
        body.put("email", change.email());
        return ResponseEntity.ok(body);
    }

    /** Never allowed by the demo policy. Present so the denial can be shown. */
    @DeleteMapping("/api/customers/{customer}")
    Map<String, Object> delete(@PathVariable String customer, HttpServletRequest request) {
        emails.remove(customer.toLowerCase());
        Map<String, Object> body = base(request);
        body.put("deleted", customer);
        return body;
    }

    private static Map<String, Object> base(HttpServletRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("decision", "allow");
        body.put("mode", request.getAttribute(DelegationFilter.MODE_ATTR));
        body.put("performedBy", request.getAttribute(DelegationFilter.AGENT_ATTR));
        body.put("onBehalfOf", request.getAttribute(DelegationFilter.CUSTOMER_ATTR));
        return body;
    }
}
