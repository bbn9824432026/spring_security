package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("chain-specific-guests")
class ChainSpecificGuestsTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void eachMatchingSecurityChainCreatesItsOwnAnonymousIdentityAndAuthorities() throws Exception {
        mockMvc.perform(get("/api/guest"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Audit-Authentication", "anonymous"))
                .andExpect(jsonPath("$.principal").value("apiGuest"))
                .andExpect(jsonPath("$.authorities[1]").value("API_GUEST"));

        mockMvc.perform(get("/web/guest"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principal").value("webGuest"))
                .andExpect(jsonPath("$.authorities[1]").value("WEB_GUEST"));
    }
}
