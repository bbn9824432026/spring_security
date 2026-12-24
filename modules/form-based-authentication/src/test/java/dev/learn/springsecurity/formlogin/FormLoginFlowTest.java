package dev.learn.springsecurity.formlogin;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.endsWith;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class FormLoginFlowTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void customLoginPageRendersExpectedFieldsAndCsrfToken() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("name=\"username\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("name=\"password\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("name=\"_csrf\"")));
    }

    @Test
    void successfulLoginSavesSecurityContextInSession() throws Exception {
        MockHttpSession session = new MockHttpSession();
        MvcResult result = mockMvc.perform(post("/login")
                        .session(session)
                        .param("username", "learner")
                        .param("password", "learnpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/dashboard"))
                .andReturn();

        MockHttpSession authenticatedSession = (MockHttpSession) result.getRequest().getSession(false);
        assertNotNull(authenticatedSession);
        assertNotNull(authenticatedSession.getAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY));
    }

    @Test
    void savedRequestWinsOverTheDefaultSuccessUrl() throws Exception {
        MvcResult requestResult = mockMvc.perform(get("/profile"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", endsWith("/login")))
                .andReturn();
        MockHttpSession session = (MockHttpSession) requestResult.getRequest().getSession(false);
        assertNotNull(session);

        mockMvc.perform(post("/login")
                        .session(session)
                        .param("username", "learner")
                        .param("password", "learnpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", endsWith("/profile?continue")));
    }

    @Test
    void failedLoginUsesOneGenericRedirect() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "learner")
                        .param("password", "wrong")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login?error"));

        mockMvc.perform(get("/login").param("error", ""))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString(
                        "Invalid username or password.")));
    }

    @Test
    void csrfFilterRejectsLoginBeforeAuthenticationRuns() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "learner")
                        .param("password", "learnpass"))
                .andExpect(status().isForbidden());
    }
}
