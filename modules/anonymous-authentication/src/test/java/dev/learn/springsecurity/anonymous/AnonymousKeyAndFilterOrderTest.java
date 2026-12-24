package dev.learn.springsecurity.anonymous;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.authentication.AnonymousAuthenticationProvider;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.GenericFilterBean;
import org.springframework.web.filter.OncePerRequestFilter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@AutoConfigureMockMvc
class AnonymousKeyAndFilterOrderTest {

    @Autowired
    private FilterChainProxy filterChainProxy;

    @Test
    void anonymousProviderAcceptsOnlyTokensCreatedWithItsKey() {
        AnonymousAuthenticationToken token = new AnonymousAuthenticationToken(
                "expected-key",
                "guest",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

        assertSame(token, new AnonymousAuthenticationProvider("expected-key").authenticate(token));
        assertThrows(
                BadCredentialsException.class,
                () -> new AnonymousAuthenticationProvider("different-key").authenticate(token));
    }

    @Test
    void anonymousFilterIsGenericAndRunsAfterLoginBeforeExceptionAndAuthorizationFilters() {
        List<jakarta.servlet.Filter> filters = filterChainProxy.getFilters("/public/hello");
        int formLogin = indexOf(filters, UsernamePasswordAuthenticationFilter.class);
        int anonymous = indexOf(filters, AnonymousAuthenticationFilter.class);
        int audit = indexOf(filters, AccessAuditFilter.class);
        int exceptionTranslation = indexOf(filters, ExceptionTranslationFilter.class);
        int authorization = indexOf(filters, AuthorizationFilter.class);

        assertEquals(GenericFilterBean.class, AnonymousAuthenticationFilter.class.getSuperclass());
        assertFalse(OncePerRequestFilter.class.isAssignableFrom(AnonymousAuthenticationFilter.class));
        assertTrue(formLogin < anonymous);
        assertTrue(anonymous < audit);
        assertTrue(audit < exceptionTranslation);
        assertTrue(exceptionTranslation < authorization);
    }

    private static int indexOf(List<jakarta.servlet.Filter> filters, Class<?> type) {
        for (int index = 0; index < filters.size(); index++) {
            if (type.isInstance(filters.get(index))) {
                return index;
            }
        }
        throw new AssertionError("Filter not found: " + type.getName());
    }

}
