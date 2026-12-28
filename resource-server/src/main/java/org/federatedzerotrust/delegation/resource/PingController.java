package org.federatedzerotrust.delegation.resource;

import java.util.Map;
import org.federatedzerotrust.delegation.common.ConsentContext;
import org.federatedzerotrust.delegation.common.Operation;
import org.federatedzerotrust.delegation.common.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class PingController {

    @GetMapping("/api/ping")
    String ping() {
        return "resource-server ok; profile=" + Profile.NAME;
    }

    /** Wiring check only: hashes a fixed sample consent context using the shared library. */
    @GetMapping("/api/demo/consent-hash")
    String sampleConsentHash() {
        ConsentContext sample = new ConsentContext(
                "customer-42",
                "agent-7",
                new Operation("/customers/42/email", "PATCH", Map.of("email", "a@example.org")),
                "n-123",
                1_000L,
                1_300L);
        return sample.hash();
    }
}
