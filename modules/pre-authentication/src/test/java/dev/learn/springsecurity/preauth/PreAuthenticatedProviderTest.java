package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationProvider;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PreAuthenticatedProviderTest {

    @Test
    void providerRejectsNullPrincipalOrCredentialsByDefaultWithoutCheckingAPassword() {
        PreAuthenticatedAuthenticationProvider provider = provider();
        assertNull(provider.authenticate(new PreAuthenticatedAuthenticationToken("alice", null)));
        assertNull(provider.authenticate(new PreAuthenticatedAuthenticationToken(null, "N/A")));
    }

    @Test
    void providerCanBeConfiguredToThrowWhenTheTokenIsMissingRequiredData() {
        PreAuthenticatedAuthenticationProvider provider = provider();
        provider.setThrowExceptionWhenTokenRejected(true);
        assertThrows(BadCredentialsException.class,
                () -> provider.authenticate(new PreAuthenticatedAuthenticationToken("alice", null)));
    }

    private static PreAuthenticatedAuthenticationProvider provider() {
        PreAuthenticatedAuthenticationProvider provider = new PreAuthenticatedAuthenticationProvider();
        provider.setPreAuthenticatedUserDetailsService(token ->
                User.withUsername(token.getName())
                        .password("{noop}N/A")
                        .roles("USER")
                        .build());
        provider.afterPropertiesSet();
        return provider;
    }
}
