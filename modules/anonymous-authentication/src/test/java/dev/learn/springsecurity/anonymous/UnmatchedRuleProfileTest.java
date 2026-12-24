package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("unmatched-rule")
class UnmatchedRuleProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void authorizeHttpRequestsDeniesUrlWithoutAMatchingRule() throws Exception {
        mockMvc.perform(get("/not-mentioned"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));

        mockMvc.perform(get("/not-mentioned").with(user("member").roles("USER")))
                .andExpect(status().isForbidden());
    }
}
