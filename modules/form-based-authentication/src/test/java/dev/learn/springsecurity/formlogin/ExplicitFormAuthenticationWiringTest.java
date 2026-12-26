package dev.learn.springsecurity.formlogin;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@AutoConfigureMockMvc
class ExplicitFormAuthenticationWiringTest {

    @Autowired
    FilterChainProxy springSecurityFilterChain;

    @Autowired
    AuthenticationManager authenticationManager;

    @Test
    void applicationUsesOneChainAndExplicitlyPlacesTheFormFilter() {
        List<SecurityFilterChain> chains = springSecurityFilterChain.getFilterChains();
        assertEquals(1, chains.size());

        List<jakarta.servlet.Filter> filters = chains.getFirst().getFilters();
        int context = indexOf(filters, SecurityContextHolderFilter.class);
        int csrf = indexOf(filters, CsrfFilter.class);
        int formLogin = indexOf(filters, UsernamePasswordAuthenticationFilter.class);
        int anonymous = indexOf(filters, AnonymousAuthenticationFilter.class);
        assertTrue(context >= 0 && csrf >= 0 && formLogin >= 0 && anonymous >= 0);
        assertTrue(context < csrf && csrf < formLogin && formLogin < anonymous);
    }

    @Test
    void providerManagerDelegatesToDaoProvider() {
        ProviderManager providerManager = assertInstanceOf(ProviderManager.class, authenticationManager);
        assertEquals(1, providerManager.getProviders().size());
        assertInstanceOf(DaoAuthenticationProvider.class, providerManager.getProviders().getFirst());
    }

    private static int indexOf(List<jakarta.servlet.Filter> filters, Class<?> filterType) {
        for (int index = 0; index < filters.size(); index++) {
            if (filterType.isInstance(filters.get(index))) {
                return index;
            }
        }
        return -1;
    }
}
