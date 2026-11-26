package dev.mcpgateway.auth;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import java.net.URI;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Validates OAuth 2.1 bearer access tokens (JWT, RS256/ES256) against a JWKS, checks issuer, audience and
 * expiry, and derives the agent ID from a claim (FR-02, DD-06). Works with Keycloak, Entra ID, or the bundled
 * dev issuer.
 */
public final class JwtAuthenticator {

    public record AgentIdentity(String agentId, String subject, String issuer) {}

    public static final class AuthException extends Exception {
        private final String code;

        public AuthException(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() { return code; }
    }

    private final DefaultJWTProcessor<SecurityContext> processor;
    private final List<String> agentClaims;

    public JwtAuthenticator(JWKSource<SecurityContext> keys, String issuer, String audience, List<String> agentClaims) {
        this.agentClaims = List.copyOf(agentClaims);
        processor = new DefaultJWTProcessor<>();
        // Access tokens may be typed "at+jwt" (RFC 9068) or plain "JWT".
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(
                JOSEObjectType.JWT, new JOSEObjectType("at+jwt"), null));
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
                Set.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256, JWSAlgorithm.PS256), keys));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                audience,
                new JWTClaimsSet.Builder().issuer(issuer).build(),
                new HashSet<>(List.of("exp", "iat", "sub"))));
    }

    public static JwtAuthenticator fromJwksUrl(String jwksUrl, String issuer, String audience, List<String> agentClaims) throws Exception {
        JWKSource<SecurityContext> src = JWKSourceBuilder.create(URI.create(jwksUrl).toURL()).retrying(true).build();
        return new JwtAuthenticator(src, issuer, audience, agentClaims);
    }

    public static JwtAuthenticator fromJwksFile(Path file, String issuer, String audience, List<String> agentClaims) throws Exception {
        JWKSet set = JWKSet.load(file.toFile()).toPublicJWKSet();
        return new JwtAuthenticator(new ImmutableJWKSet<>(set), issuer, audience, agentClaims);
    }

    public AgentIdentity authenticate(String authorizationHeader) throws AuthException {
        if (authorizationHeader == null || authorizationHeader.isBlank()) {
            throw new AuthException("auth.missing_token", "missing bearer token");
        }
        String[] parts = authorizationHeader.trim().split("\\s+", 2);
        if (parts.length != 2 || !parts[0].equalsIgnoreCase("Bearer")) {
            throw new AuthException("auth.bad_scheme", "authorization must use the Bearer scheme");
        }
        JWTClaimsSet claims;
        try {
            claims = processor.process(parts[1], null);
        } catch (Exception e) {
            throw new AuthException("auth.invalid_token", "token rejected: " + e.getMessage());
        }
        for (String c : agentClaims) {
            Object v = claims.getClaim(c);
            if (v instanceof String s && !s.isBlank()) {
                return new AgentIdentity(s, claims.getSubject(), claims.getIssuer());
            }
        }
        throw new AuthException("auth.no_agent_claim", "token has none of the agent claims " + agentClaims);
    }
}
