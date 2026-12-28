package org.federatedzerotrust.delegation.console;

import org.federatedzerotrust.delegation.common.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class PingController {

    @GetMapping("/api/ping")
    String ping() {
        return "support-console ok; profile=" + Profile.NAME;
    }
}
