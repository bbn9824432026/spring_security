package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("principal-change")
class PrincipalChangePreAuthenticationTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void changedHeaderInvalidatesThePreviousSessionAndAuthenticatesTheNewPrincipal() throws Exception {
        MvcResult first = mockMvc.perform(get("/api/me").header("X-Authenticated-User", "alice"))
                .andExpect(status().isOk())
                .andReturn();
        MockHttpSession previousSession = (MockHttpSession) first.getRequest().getSession(false);
        assertNotNull(previousSession);

        MvcResult changed = mockMvc.perform(get("/api/me")
                        .session(previousSession)
                        .header("X-Authenticated-User", "bob"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("bob"))
                .andReturn();

        assertTrue(previousSession.isInvalid());
        assertNotNull(changed.getRequest().getSession(false));
    }
}
