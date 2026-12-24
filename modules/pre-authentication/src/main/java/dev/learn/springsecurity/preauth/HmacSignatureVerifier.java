package dev.learn.springsecurity.preauth;

import jakarta.servlet.http.HttpServletRequest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

public final class HmacSignatureVerifier {

    static final long ALLOWED_CLOCK_SKEW_SECONDS = 30;

    private final byte[] secret;

    public HmacSignatureVerifier(String secret) {
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        if (this.secret.length < 32) {
            throw new IllegalArgumentException("The lab HMAC secret must contain at least 32 UTF-8 bytes");
        }
    }

    public Optional<VerifiedGatewayIdentity> verify(HttpServletRequest request) {
        String username = request.getHeader("X-Gateway-User");
        String timestamp = request.getHeader("X-Gateway-Timestamp");
        String roles = request.getHeader("X-Gateway-Roles");
        String signature = request.getHeader("X-Gateway-Signature");
        if (username == null || username.isBlank()
                || timestamp == null || roles == null || signature == null) {
            return Optional.empty();
        }

        final long issuedAt;
        try {
            issuedAt = Long.parseLong(timestamp);
        } catch (NumberFormatException exception) {
            return Optional.empty();
        }

        long now = Instant.now().getEpochSecond();
        if (issuedAt < now - ALLOWED_CLOCK_SKEW_SECONDS
                || issuedAt > now + ALLOWED_CLOCK_SKEW_SECONDS) {
            return Optional.empty();
        }

        // Timestamp bounds limit replay time; signing all identity fields prevents role/header substitution.
        byte[] expected = sign(username, timestamp, roles);
        final byte[] supplied;
        try {
            supplied = Base64.getUrlDecoder().decode(signature);
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
        // Do not use String.equals for a secret-derived MAC comparison.
        if (!MessageDigest.isEqual(expected, supplied)) {
            return Optional.empty();
        }
        return Optional.of(new VerifiedGatewayIdentity(username, roles));
    }

    public byte[] sign(String username, String timestamp, String roles) {
        String canonicalMessage = username + "\n" + timestamp + "\n" + roles;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(canonicalMessage.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HmacSHA256 is not available in this Java runtime", exception);
        }
    }

    public record VerifiedGatewayIdentity(String username, String roles) {
    }
}
