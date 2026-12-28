package org.federatedzerotrust.delegation.as;

import java.time.Clock;
import org.federatedzerotrust.delegation.common.ProfileServer;
import org.federatedzerotrust.delegation.common.RuleTenantPolicy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class AsConfig {

    @Bean
    ProfileServer profileServer(
            @Value("${as.issuer}") String issuer,
            @Value("${as.resource-audience}") String resourceAudience,
            @Value("${as.rp-id}") String rpId,
            @Value("${as.origin}") String origin,
            @Value("${as.ttl.approval-request-seconds:300}") long approvalRequestTtl,
            @Value("${as.ttl.approval-token-seconds:300}") long approvalTokenTtl,
            @Value("${as.ttl.session-seconds:600}") long sessionTtl,
            @Value("${as.ttl.poll-interval-seconds:2}") int pollInterval) {
        ProfileServer.Config config = new ProfileServer.Config(
                issuer, resourceAudience, rpId, origin,
                approvalRequestTtl,  // default 300: the customer has five minutes to approve
                approvalTokenTtl,    // default 300: the approval token lives five minutes
                sessionTtl,          // default 600: the session token lives ten minutes
                pollInterval);       // default 2: poll interval in seconds
        return new ProfileServer(config, RuleTenantPolicy.demo(), Clock.systemUTC());
    }
}
