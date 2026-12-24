package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "lab.gateway.hmac-secret=test-only-secret-with-more-than-32-bytes")
@AutoConfigureMockMvc
@ActiveProfiles("signed-gateway")
class SignedGatewayPreAuthenticationTest {

    private static final String SECRET = "test-only-secret-with-more-than-32-bytes";

    @Autowired
    MockMvc mockMvc;

    @Test
    void signedIdentityAndRoleHeaderAreAccepted() throws Exception {
        mockMvc.perform(signedRequest("admin", "ROLE_USER,ROLE_ADMIN", Instant.now().getEpochSecond()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("admin"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_ADMIN"))
                .andExpect(jsonPath("$.authorities[1]").value("ROLE_USER"));
        mockMvc.perform(requestWithInvalidSignature(
                        "admin", "ROLE_USER,ROLE_ADMIN", Instant.now().getEpochSecond()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void roleChangesAndExpiredTimestampsInvalidateTheSignature() throws Exception {
        long now = Instant.now().getEpochSecond();
        mockMvc.perform(requestWithAlteredRoles("admin", "ROLE_USER", "ROLE_USER,ROLE_ADMIN", now))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(signedRequest("admin", "ROLE_ADMIN", now - 60))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void signedGatewayStillCannotAuthenticateAnUnknownLocalAccount() throws Exception {
        mockMvc.perform(signedRequest("not-in-local-directory", "ROLE_ADMIN",
                        Instant.now().getEpochSecond()))
                .andExpect(status().isUnauthorized());
    }

    private static MockHttpServletRequestBuilder signedRequest(String username, String roles, long issuedAt)
            throws Exception {
        String timestamp = Long.toString(issuedAt);
        return requestWithSignature(username, roles, roles, timestamp, null);
    }

    private static MockHttpServletRequestBuilder requestWithAlteredRoles(
            String username, String signedRoles, String sentRoles, long issuedAt) throws Exception {
        return requestWithSignature(username, signedRoles, sentRoles, Long.toString(issuedAt), null);
    }

    private static MockHttpServletRequestBuilder requestWithInvalidSignature(
            String username, String roles, long issuedAt) throws Exception {
        return requestWithSignature(username, roles, roles, Long.toString(issuedAt), "tampered");
    }

    private static MockHttpServletRequestBuilder requestWithSignature(
            String username, String signedRoles, String sentRoles, String timestamp, String signatureOverride)
            throws Exception {
        String payload = username + "\n" + timestamp + "\n" + signedRoles;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String signature = signatureOverride != null ? signatureOverride : Base64.getUrlEncoder().withoutPadding()
                .encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        return get("/api/me")
                .header("X-Gateway-User", username)
                .header("X-Gateway-Timestamp", timestamp)
                .header("X-Gateway-Roles", sentRoles)
                .header("X-Gateway-Signature", signature);
    }
}
