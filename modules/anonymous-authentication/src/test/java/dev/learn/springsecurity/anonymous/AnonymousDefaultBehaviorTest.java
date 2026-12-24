package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.security.core.context.SecurityContextHolder;
import jakarta.servlet.ServletException;

import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AnonymousDefaultBehaviorTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void permitAllStillHasAnAnonymousTokenAndDoesNotCreateASession() throws Exception {
        mockMvc.perform(get("/public/hello"))
                .andExpect(status().isOk())
                .andExpect(content().string("public"))
                .andExpect(header().string("X-Audit-Authentication", "anonymous"))
                .andExpect(cookie().doesNotExist("JSESSIONID"));

        mockMvc.perform(get("/probe/context"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticationType").value("AnonymousAuthenticationToken"))
                .andExpect(jsonPath("$.authenticatedFlag").value(true))
                .andExpect(jsonPath("$.credentialsNull").value(false))
                .andExpect(jsonPath("$.credentialsEmpty").value(true))
                .andExpect(jsonPath("$.anonymous").value(true))
                .andExpect(jsonPath("$.principal").value("anonymousUser"))
                .andExpect(jsonPath("$.principalType").value("String"))
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_ANONYMOUS")));
    }

    @Test
    void javaAuthenticatedFlagIsTrueButTrustResolverRecognizesTheVisitor() throws Exception {
        mockMvc.perform(get("/probe/java-check"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenAuthenticatedFlag").value(true))
                .andExpect(jsonPath("$.realAuthenticatedPrincipal").value(false));
    }

    @Test
    void currentSecurityContextSupportsPersonalizedGuestAndUserResponses() throws Exception {
        mockMvc.perform(get("/probe/personalized"))
                .andExpect(status().isOk())
                .andExpect(content().string("Hello, Guest! Please login for personalized content."));

        mockMvc.perform(get("/probe/personalized").with(user("member").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(content().string("Hello, member!"));
    }

    @Test
    void methodSecuritySpelExcludesAnonymousButAllowsOnlyAnonymousForIsAnonymous() throws Exception {
        mockMvc.perform(get("/probe/method-authenticated"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));

        mockMvc.perform(get("/probe/method-not-anonymous"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));

        mockMvc.perform(get("/probe/method-anonymous"))
                .andExpect(status().isOk())
                .andExpect(content().string("method allows only anonymous users"));
    }

    @Test
    void methodRoleCheckDistinguishesVisitorFromRealUser() throws Exception {
        mockMvc.perform(get("/probe/method-role"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));

        mockMvc.perform(get("/probe/method-role").with(user("member").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(content().string("role-protected method"));

        mockMvc.perform(get("/probe/method-admin").with(user("member").roles("USER")))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/probe/method-admin"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));
    }

    @Test
    void realUserPassesRoleChecksAndAuditFilterSeesAuthentication() throws Exception {
        mockMvc.perform(get("/user/home").with(user("member").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(content().string("hello member"))
                .andExpect(header().string("X-Audit-Authentication", "authenticated"));
    }

    @Test
    void protectedUrlRedirectsAnonymousVisitorToConfiguredFormLogin() throws Exception {
        mockMvc.perform(get("/user/home"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/login"));
    }

    @Test
    void userDetailsControllerArgumentCanBeNullForAnonymousRequestInThisRuntime() throws Exception {
        mockMvc.perform(get("/probe/mvc-authentication"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticationParameterNull").value(true));
    }

    @Test
    void anonymousPrincipalIsNotUserDetails() throws Exception {
        ServletException exception = assertThrows(
                ServletException.class,
                () -> mockMvc.perform(get("/probe/unsafe-user-details-cast")));
        assertEquals(ClassCastException.class, exception.getCause().getClass());
    }

    @Test
    void anonymousTokenIsNotPersistedAcrossRequests() throws Exception {
        mockMvc.perform(get("/probe/context"))
                .andExpect(status().isOk())
                .andExpect(cookie().doesNotExist("JSESSIONID"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());

        mockMvc.perform(get("/probe/context"))
                .andExpect(status().isOk())
                .andExpect(cookie().doesNotExist("JSESSIONID"));
    }
}
