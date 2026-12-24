package dev.learn.springsecurity.corearchitecture;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("broken-narrow-chain")
class UnmatchedChainTrapTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void pathNotMatchedByAnyChainPassesThroughWithoutSecurityFilters() throws Exception {
        mockMvc.perform(get("/public"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("X-Security-Chain"));
    }

    @Test
    void matchedPathStillUsesItsConfiguredChain() throws Exception {
        mockMvc.perform(get("/api/whoami").with(httpBasic("api-reader", "apipass")))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Security-Chain", "narrow-api"));
    }
}
