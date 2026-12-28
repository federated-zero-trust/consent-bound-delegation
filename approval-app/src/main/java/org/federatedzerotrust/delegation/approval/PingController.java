package org.federatedzerotrust.delegation.approval;

import org.federatedzerotrust.delegation.common.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class PingController {

    @GetMapping("/api/ping")
    String ping() {
        return "approval-app ok; profile=" + Profile.NAME;
    }
}
