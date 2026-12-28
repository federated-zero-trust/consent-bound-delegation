package org.federatedzerotrust.delegation.as;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.MalformedURLException;
import java.net.URI;
import java.util.Set;
import org.federatedzerotrust.delegation.common.ProtocolException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Verifies access tokens issued by Keycloak: signature, issuer, lifetime. */
@Component
class KeycloakTokens {

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    KeycloakTokens(
            @Value("${keycloak.issuer}") String issuer,
            @Value("${keycloak.jwks-uri}") String jwksUri) throws MalformedURLException {
        JWKSource<SecurityContext> keys = JWKSourceBuilder.<SecurityContext>create(URI.create(jwksUri).toURL()).build();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                new JWTClaimsSet.Builder().issuer(issuer).build(),
                Set.of("sub", "exp", "iat")));
    }

    /** @throws ProtocolException invalid_token when the token cannot be verified */
    JWTClaimsSet verify(String jwt) {
        try {
            return processor.process(jwt, null);
        } catch (Exception e) {
            throw new ProtocolException("invalid_token", "the token is not valid");
        }
    }
}
