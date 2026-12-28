package org.federatedzerotrust.delegation.resource;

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
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Verifies the signature (Keycloak's RS256 keys), the issuer and the expiry of an access token.
 *
 * <p>Not checked yet: the audience. A real resource server must also require its own audience,
 * and sender-constrain the token (mTLS or DPoP). See docs/ARCHITECTURE.md.
 */
@Component
class TokenVerifier {

    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    TokenVerifier(
            @Value("${keycloak.issuer}") String issuer,
            @Value("${keycloak.jwks-uri}") String jwksUri) throws MalformedURLException {
        JWKSource<SecurityContext> keys = JWKSourceBuilder.<SecurityContext>create(URI.create(jwksUri).toURL()).build();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                new JWTClaimsSet.Builder().issuer(issuer).build(),
                Set.of("sub", "exp", "iat")));
    }

    /** @throws Exception if the token is malformed, badly signed, expired or from another issuer */
    JWTClaimsSet verify(String token) throws Exception {
        return processor.process(token, null);
    }
}
