package dev.mcpgateway.tools;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/**
 * Local development issuer: creates an RSA key pair and mints per-agent access tokens.
 * Not for production: use Keycloak, Entra ID, or another OAuth 2.1 authorization server.
 *
 * <pre>
 *   java -cp gateway.jar dev.mcpgateway.tools.DevTokens init  config/dev-keys
 *   java -cp gateway.jar dev.mcpgateway.tools.DevTokens mint  config/dev-keys research-bot [ttlMinutes]
 * </pre>
 */
public final class DevTokens {
    public static final String ISSUER = "http://localhost/dev-issuer";
    public static final String AUDIENCE = "secure-mcp-gateway";

    private DevTokens() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: DevTokens init <dir> | mint <dir> <agent-id> [ttl-minutes]");
            System.exit(2);
        }
        Path dir = Path.of(args[1]);
        switch (args[0]) {
            case "init" -> {
                init(dir);
                System.out.println("wrote " + dir.resolve("jwks.json") + " and " + dir.resolve("signing-key.json"));
            }
            case "mint" -> {
                if (args.length < 3) throw new IllegalArgumentException("agent id required");
                long ttl = args.length > 3 ? Long.parseLong(args[3]) : 24 * 60;
                System.out.println(mint(dir, args[2], Duration.ofMinutes(ttl)));
            }
            default -> throw new IllegalArgumentException("unknown command " + args[0]);
        }
    }

    public static void init(Path dir) throws Exception {
        Files.createDirectories(dir);
        Path priv = dir.resolve("signing-key.json");
        if (Files.exists(priv)) return;
        RSAKey key = new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).keyID("dev-" + UUID.randomUUID().toString().substring(0, 8)).generate();
        Files.writeString(priv, key.toJSONString(), StandardCharsets.UTF_8);
        Files.writeString(dir.resolve("jwks.json"), new JWKSet(key.toPublicJWK()).toString(), StandardCharsets.UTF_8);
    }

    public static String mint(Path dir, String agentId, Duration ttl) throws Exception {
        RSAKey key = RSAKey.parse(Files.readString(dir.resolve("signing-key.json"), StandardCharsets.UTF_8));
        return mint(key, agentId, ttl);
    }

    public static String mint(RSAKey key, String agentId, Duration ttl) throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .subject("agent:" + agentId)
                .claim("azp", agentId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(ttl)))
                .jwtID(UUID.randomUUID().toString())
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                .type(new JOSEObjectType("at+jwt")).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
