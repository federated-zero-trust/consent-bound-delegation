package org.federatedzerotrust.delegation.as;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Reference authorization server for the consent-bound delegation profile. It is a demo: state is
 * in memory and the passkey enrollment and approval-list endpoints are not authenticated.
 */
@SpringBootApplication
public class AuthorizationServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthorizationServerApplication.class, args);
    }
}
