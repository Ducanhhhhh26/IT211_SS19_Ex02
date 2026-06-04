package springboot.ex02;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InsecureTokenServiceTests {
    private static final String SECRET = "0123456789ABCDEF0123456789ABCDEF";
    private static final String ATTACKER_SECRET = "FEDCBA9876543210FEDCBA9876543210";

    @Test
    void validTokenIsAcceptedWithConfiguredSecret() {
        InsecureTokenService service = new InsecureTokenService(SECRET, 15);
        String token = service.generateAccessToken("alice");

        assertTrue(service.validateToken(token));
    }

    @Test
    void forgedTokenSignedWithDifferentSecretIsRejected() {
        InsecureTokenService service = new InsecureTokenService(SECRET, 15);
        InsecureTokenService attacker = new InsecureTokenService(ATTACKER_SECRET, 15);
        String forgedToken = attacker.generateAccessToken("admin");

        assertFalse(service.validateToken(forgedToken));
    }

    @Test
    void tokenConfiguredToExpireImmediatelyIsRejected() {
        InsecureTokenService service = new InsecureTokenService(SECRET, 0);
        String token = service.generateAccessToken("bob");

        assertFalse(service.validateToken(token));
    }
}
