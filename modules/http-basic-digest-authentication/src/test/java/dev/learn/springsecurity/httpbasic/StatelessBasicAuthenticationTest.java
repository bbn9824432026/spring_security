package dev.learn.springsecurity.httpbasic;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class StatelessBasicAuthenticationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApiClientUserDetailsService userDetailsService;

    @BeforeEach
    void resetLookupCount() {
        userDetailsService.resetLookupCount();
    }

    @Test
    void publicApiDoesNotRequireCredentials() throws Exception {
        mockMvc.perform(get("/api/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("pong"));
    }

    @Test
    void validBasicCredentialsAuthenticateWithoutCreatingASession() throws Exception {
        mockMvc.perform(get("/api/data").with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("api-reader"))
                .andExpect(jsonPath("$.authorities").isArray())
                .andExpect(cookie().doesNotExist("JSESSIONID"))
                .andDo(result -> assertNull(result.getRequest().getSession(false)));
    }

    @Test
    void credentialsAreCheckedAgainOnEveryStatelessRequest() throws Exception {
        mockMvc.perform(get("/api/data").with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/data").with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isOk());

        org.junit.jupiter.api.Assertions.assertEquals(2, userDetailsService.lookupCount());
    }

    @Test
    void missingAndInvalidCredentialsReturnSafeJson401() throws Exception {
        mockMvc.perform(get("/api/data").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist("WWW-Authenticate"))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.message").value("Authentication required"))
                .andExpect(jsonPath("$.path").value("/api/data"));

        mockMvc.perform(get("/api/data").with(httpBasic("api-reader", "wrong-secret")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Authentication required"));

        mockMvc.perform(get("/api/data").with(httpBasic("unknown-client", "wrong-secret")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Authentication required"));
    }

    @Test
    void malformedBase64IsA401RatherThanAnApplicationError() throws Exception {
        mockMvc.perform(get("/api/data").header("Authorization", "Basic @@@invalid@@@"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Unauthorized"));
    }

    @Test
    void decodedBasicValueWithoutAColonIsAlsoRejected() throws Exception {
        String encodedWithoutColon = Base64.getEncoder()
                .encodeToString("not-a-username-password-pair".getBytes(StandardCharsets.UTF_8));

        mockMvc.perform(get("/api/data").header("Authorization", "Basic " + encodedWithoutColon))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Unauthorized"));
    }

    @Test
    void authenticatedClientWithoutTheRequiredRoleGetsJson403() throws Exception {
        mockMvc.perform(get("/api/admin/report").with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have permission to access this resource"));

        mockMvc.perform(get("/api/admin/report").with(httpBasic("api-admin", "admin-secret")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("api-admin"));
    }

    @Test
    void inactiveClientsAndExpiredSecretsAreRejected() throws Exception {
        mockMvc.perform(get("/api/data").with(httpBasic("inactive-client", "inactive-secret")))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/data").with(httpBasic("expired-secret", "expired-secret")))
                .andExpect(status().isUnauthorized());
    }
}
