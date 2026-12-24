package dev.learn.springsecurity.httpbasic;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("mixed-login")
class MixedLoginProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void oneChainNegotiatesFormRedirectForHtmlAndBasicChallengeForJson() throws Exception {
        mockMvc.perform(get("/web/dashboard").accept(MediaType.TEXT_HTML))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));

        mockMvc.perform(get("/api/data").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.startsWith("Basic")));
    }

    @Test
    void matchingFormPostIsHandledBeforeAnOtherwiseValidBasicHeader() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "api-reader")
                        .param("password", "wrong-secret")
                        .with(httpBasic("api-admin", "admin-secret")))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login?error"));
    }
}
