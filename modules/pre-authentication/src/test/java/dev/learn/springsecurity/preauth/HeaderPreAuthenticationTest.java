package dev.learn.springsecurity.preauth;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.preauth.RequestHeaderAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class HeaderPreAuthenticationTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    FilterChainProxy springSecurityFilterChain;

    @Test
    void publicRequestNeedsNoIdentityAndPrivateRequestNeedsAnExistingLocalUser() throws Exception {
        mockMvc.perform(get("/api/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("public"));
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/me").header("X-Authenticated-User", "alice"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.authorities[0]").value("ROLE_USER"));
        mockMvc.perform(get("/api/me").header("X-Authenticated-User", "unknown"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void authorizationUsesTheLocallyLoadedAuthorities() throws Exception {
        mockMvc.perform(get("/api/admin/report").header("X-Authenticated-User", "alice"))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/admin/report").header("X-Authenticated-User", "admin"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user").value("admin"));
        mockMvc.perform(get("/api/me").header("X-Authenticated-User", "blocked"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void statelessHeaderAuthenticationDoesNotCreateASession() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/me").header("X-Authenticated-User", "alice"))
                .andExpect(status().isOk())
                .andReturn();
        assertNull(result.getRequest().getSession(false));
        assertNull(result.getResponse().getCookie("JSESSIONID"));
    }

    @Test
    void preAuthenticationRunsAfterContextLoadingAndBeforeAnonymousAuthentication() {
        List<Filter> filters = springSecurityFilterChain.getFilterChains().getFirst().getFilters();
        int context = indexOf(filters, SecurityContextHolderFilter.class);
        int preAuthentication = indexOf(filters, RequestHeaderAuthenticationFilter.class);
        int anonymous = indexOf(filters, AnonymousAuthenticationFilter.class);
        int authorization = indexOf(filters, AuthorizationFilter.class);
        assertTrue(context >= 0 && preAuthentication >= 0 && anonymous >= 0 && authorization >= 0);
        assertTrue(context < preAuthentication && preAuthentication < anonymous && anonymous < authorization);
    }

    private static int indexOf(List<Filter> filters, Class<? extends Filter> filterType) {
        for (int index = 0; index < filters.size(); index++) {
            if (filterType.isInstance(filters.get(index))) {
                return index;
            }
        }
        return -1;
    }
}
