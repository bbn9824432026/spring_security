package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("no-entry-point")
class NoAuthenticationMechanismTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void anonymousAccessDenialDefaultsTo403WithoutBasicOrFormLogin() throws Exception {
        mockMvc.perform(get("/user/home"))
                .andExpect(status().isForbidden());
    }
}
