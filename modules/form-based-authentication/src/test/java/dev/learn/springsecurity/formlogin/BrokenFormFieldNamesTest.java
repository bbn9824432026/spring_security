package dev.learn.springsecurity.formlogin;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("broken-fields")
class BrokenFormFieldNamesTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void mismatchedFormNamesCauseAuthenticationFailure() throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", "learner")
                        .param("password", "learnpass")
                        .with(csrf()))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login?error"));
    }
}
