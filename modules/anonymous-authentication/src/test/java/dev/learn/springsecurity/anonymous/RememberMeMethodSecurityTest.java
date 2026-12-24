package dev.learn.springsecurity.anonymous;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class RememberMeMethodSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void isAuthenticatedAllowsRememberMeButIsFullyAuthenticatedRequiresFreshLogin() throws Exception {
        RememberMeAuthenticationToken rememberMe = new RememberMeAuthenticationToken(
                "test-key",
                "returning-member",
                List.of(new SimpleGrantedAuthority("ROLE_USER")));

        mockMvc.perform(get("/probe/method-authenticated").with(authentication(rememberMe)))
                .andExpect(status().isOk())
                .andExpect(content().string("method allows authenticated and remember-me users"));

        mockMvc.perform(get("/probe/method-fully-authenticated").with(authentication(rememberMe)))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));
    }

    @Test
    void fullAuthenticationAllowsBothAuthenticatedAndFullyAuthenticatedExpressions() throws Exception {
        mockMvc.perform(get("/probe/method-fully-authenticated").with(
                        org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
                                .user("member").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(content().string("method requires full authentication"));
    }
}
