package springboot.ex02;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.concurrent.TimeUnit;

public class InsecureTokenService {
    private static final Logger log = LoggerFactory.getLogger(InsecureTokenService.class);
    private static final String JWT_SECRET_ENV = "JWT_SECRET_KEY";
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;
    private static final int MIN_SECRET_BYTES = 32;

    private final String secretKey;
    private final long accessTokenExpirationMinutes;

    public InsecureTokenService() {
        this(System.getenv(JWT_SECRET_ENV), ACCESS_TOKEN_EXPIRATION_MINUTES);
    }

    InsecureTokenService(String secretKey, long accessTokenExpirationMinutes) {
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalArgumentException("JWT_SECRET_KEY environment variable is not set or is empty.");
        }
        if (secretKey.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException("JWT_SECRET_KEY must be at least 32 bytes long for HS256.");
        }

        this.secretKey = secretKey;
        this.accessTokenExpirationMinutes = accessTokenExpirationMinutes;
    }

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(secretKey.getBytes(StandardCharsets.UTF_8));
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(accessTokenExpirationMinutes, ChronoUnit.MINUTES);

        return Jwts.builder()
                .subject(username)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith((javax.crypto.SecretKey) getSigningKey())
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (ExpiredJwtException e) {
            log.warn("Token rejected: expired for subject '{}'.", e.getClaims().getSubject());
        } catch (SignatureException | MalformedJwtException | UnsupportedJwtException | IllegalArgumentException e) {
            log.warn("Token rejected: invalid or forged token. Reason: {}", e.getMessage());
        } catch (JwtException e) {
            log.warn("Token rejected: {}", e.getMessage());
        }
        return false;
    }

    public static void main(String[] args) throws InterruptedException {
        InsecureTokenService service;
        try {
            service = new InsecureTokenService();
        } catch (IllegalArgumentException ex) {
            System.err.println(ex.getMessage());
            System.err.println("Set JWT_SECRET_KEY to a strong 32-byte-or-longer secret before running this demo.");
            return;
        }

        String username = "testUser";

        System.out.println("--- Forged token attempt ---");
        String attackerSecret = "AnEasilyGuessedKeyThatIsDifferentAndNotTheRealOne";
        InsecureTokenService attackerService = new InsecureTokenService(attackerSecret, ACCESS_TOKEN_EXPIRATION_MINUTES);
        String forgedToken = attackerService.generateAccessToken("admin");
        System.out.println("Forged token accepted? " + service.validateToken(forgedToken));

        System.out.println();
        System.out.println("--- Valid token issuance ---");
        String validToken = service.generateAccessToken(username);
        System.out.println("Valid token accepted immediately? " + service.validateToken(validToken));

        long waitMillis = TimeUnit.MINUTES.toMillis(ACCESS_TOKEN_EXPIRATION_MINUTES) + 1_000L;
        System.out.println("Waiting " + TimeUnit.MILLISECONDS.toMinutes(waitMillis) + " minutes and 1 second for expiration...");
        Thread.sleep(waitMillis);

        System.out.println("Valid token accepted after expiration? " + service.validateToken(validToken));
    }
}
