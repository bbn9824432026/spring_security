package dev.learn.springsecurity.httpbasic;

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
@ActiveProfiles("basic-challenge")
class BasicChallengeProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void missingCredentialsReceiveTheBasicChallengeAndRealm() throws Exception {
        mockMvc.perform(get("/api/data"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        "WWW-Authenticate",
                        org.hamcrest.Matchers.startsWith("Basic realm=\"My Application API\"")));
    }

    @Test
    void badCredentialsUseTheSameChallengeEntryPoint() throws Exception {
        mockMvc.perform(get("/api/data").with(httpBasic("api-reader", "wrong-secret")))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        "WWW-Authenticate",
                        org.hamcrest.Matchers.startsWith("Basic realm=\"My Application API\"")));
    }
}
