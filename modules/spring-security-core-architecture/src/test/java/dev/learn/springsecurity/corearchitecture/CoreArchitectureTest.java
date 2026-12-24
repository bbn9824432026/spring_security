package dev.learn.springsecurity.corearchitecture;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class CoreArchitectureTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void permitAllStillTraversesTheSelectedSecurityChain() throws Exception {
        mockMvc.perform(get("/public"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Security-Chain", "application"));
    }

    @Test
    void firstMatchingApiChainAuthenticatesWithoutCreatingASession() throws Exception {
        mockMvc.perform(get("/api/whoami").with(httpBasic("api-reader", "apipass")))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Security-Chain", "api"))
                .andExpect(jsonPath("$.name").value("api-reader"))
                .andExpect(jsonPath("$.authorities", hasItem("API_READ")))
                .andExpect(cookie().doesNotExist("JSESSIONID"));
    }

    @Test
    void roleAndAuthorityChecksAreDifferent() throws Exception {
        mockMvc.perform(get("/admin/whoami").with(httpBasic("user", "userpass")))
                .andExpect(status().isForbidden())
                .andExpect(header().string("X-Security-Chain", "admin"));

        mockMvc.perform(get("/admin/whoami").with(httpBasic("admin", "adminpass")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_ADMIN")));
    }

    @Test
    void anonymousAuthenticationFailureUsesBasicEntryPoint() throws Exception {
        mockMvc.perform(get("/whoami"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("X-Security-Chain", "application"));
    }

    @Test
    void contextHolderIsClearedAfterTheRequest() throws Exception {
        mockMvc.perform(get("/whoami").with(httpBasic("user", "userpass")))
                .andExpect(status().isOk());

        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void contextDoesNotCrossThreadsUnlessTheTaskIsDelegated() throws Exception {
        mockMvc.perform(get("/context-threads").with(httpBasic("user", "userpass")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requestThread").value("user"))
                .andExpect(jsonPath("$.rawWorker").value("none"))
                .andExpect(jsonPath("$.delegatedWorker").value("user"));
    }
}
