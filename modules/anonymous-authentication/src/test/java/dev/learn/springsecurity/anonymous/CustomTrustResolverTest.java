package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("custom-trust-resolver")
class CustomTrustResolverTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void serviceAccountClassifiedAsAnonymousUsesEntryPointRatherThan403Handler() throws Exception {
        mockMvc.perform(get("/user/home").with(authentication(new ServiceAccountAuthenticationToken())))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));
    }
}
