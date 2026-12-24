package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("guest-authorities")
class GuestAuthorityProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void customGuestPrincipalAndAuthorityCanOpenCatalog() throws Exception {
        mockMvc.perform(get("/catalog"))
                .andExpect(status().isOk())
                .andExpect(content().string("catalog for guest or user with VIEW_CATALOG"));

        mockMvc.perform(get("/probe/context"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principalType").value("GuestPrincipal"))
                .andExpect(jsonPath("$.principal.username").value("guest"))
                .andExpect(jsonPath("$.principal.displayName").value("Guest User"))
                .andExpect(jsonPath("$.authorities", hasItem("READ_PUBLIC_CONTENT")))
                .andExpect(jsonPath("$.authorities", hasItem("VIEW_CATALOG")));
    }

    @Test
    void realUserDoesNotInheritAuthoritiesGrantedOnlyToAnonymousToken() throws Exception {
        mockMvc.perform(get("/catalog").with(user("member").roles("USER")))
                .andExpect(status().isForbidden());
    }
}
