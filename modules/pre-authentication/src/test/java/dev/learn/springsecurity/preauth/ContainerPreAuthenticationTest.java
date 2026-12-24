package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.security.Principal;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("jee")
class ContainerPreAuthenticationTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void containerPrincipalAndMappableRoleBecomeSpringAuthentication() throws Exception {
        mockMvc.perform(get("/api/me").with(containerIdentity("alice", "ROLE_USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));
    }

    @Test
    void mappedContainerRoleControlsAuthorization() throws Exception {
        mockMvc.perform(get("/api/admin/report").with(containerIdentity("admin", "ROLE_ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user").value("admin"));
        mockMvc.perform(get("/api/admin/report").with(containerIdentity("alice", "ROLE_USER")))
                .andExpect(status().isForbidden());
    }

    private static RequestPostProcessor containerIdentity(String name, String role) {
        return request -> {
            request.setUserPrincipal((Principal) () -> name);
            request.addUserRole(role);
            return request;
        };
    }
}
