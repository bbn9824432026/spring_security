package dev.learn.springsecurity.httpbasic;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("stateful-basic")
class StatefulBasicProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApiClientUserDetailsService userDetailsService;

    @BeforeEach
    void resetLookupCount() {
        userDetailsService.resetLookupCount();
    }

    @Test
    void successfulBasicAuthenticationPersistsContextInHttpSession() throws Exception {
        MvcResult firstRequest = mockMvc.perform(get("/api/data")
                        .with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isOk())
                .andReturn();

        MockHttpSession session = (MockHttpSession) firstRequest.getRequest().getSession(false);
        assertNotNull(session);

        mockMvc.perform(get("/api/data").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("api-reader"));
        assertEquals(1, userDetailsService.lookupCount());
    }

    @Test
    void sameSessionUserWinsButDifferentBasicUsernameTriggersAuthentication() throws Exception {
        MvcResult firstRequest = mockMvc.perform(get("/api/data")
                        .with(httpBasic("api-reader", "read-secret")))
                .andExpect(status().isOk())
                .andReturn();
        MockHttpSession session = (MockHttpSession) firstRequest.getRequest().getSession(false);

        mockMvc.perform(get("/api/data")
                        .session(session)
                        .with(httpBasic("api-reader", "wrong-secret")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("api-reader"));
        assertEquals(1, userDetailsService.lookupCount());

        mockMvc.perform(get("/api/data")
                        .session(session)
                        .with(httpBasic("api-admin", "admin-secret")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("api-admin"));
        assertEquals(2, userDetailsService.lookupCount());
    }
}
