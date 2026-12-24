package dev.learn.springsecurity.formlogin;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("role-success")
class RoleBasedSuccessHandlerTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void regularUserIsRedirectedToDashboardByCustomHandler() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "learner")
                        .param("password", "learnpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/dashboard"));
    }

    @Test
    void administratorIsRedirectedToAdminHomeByCustomHandler() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "admin")
                        .param("password", "adminpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/admin/home"));
    }

    @Test
    void customHandlerOverridesSavedRequestDestination() throws Exception {
        MvcResult requestResult = mockMvc.perform(get("/profile"))
                .andExpect(status().isFound())
                .andReturn();
        MockHttpSession session = (MockHttpSession) requestResult.getRequest().getSession(false);
        assertNotNull(session);

        mockMvc.perform(post("/login")
                        .session(session)
                        .param("username", "learner")
                        .param("password", "learnpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/dashboard"));
    }
}
