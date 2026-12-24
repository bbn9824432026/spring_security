package dev.learn.springsecurity.preauth;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.AuthenticationUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

public final class SignedGatewayUserDetailsService
        implements AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> {

    private static final Set<String> ALLOWED_AUTHORITIES = Set.of("ROLE_USER", "ROLE_ADMIN");

    private final UserDetailsService userDetailsService;

    public SignedGatewayUserDetailsService(UserDetailsService userDetailsService) {
        this.userDetailsService = userDetailsService;
    }

    @Override
    public UserDetails loadUserDetails(PreAuthenticatedAuthenticationToken token)
            throws UsernameNotFoundException {
        if (!(token.getPrincipal() instanceof String username)) {
            throw new BadCredentialsException("The signed gateway principal must be a username");
        }
        UserDetails knownUser = userDetailsService.loadUserByUsername(username);
        if (!(token.getCredentials() instanceof String roleHeader)) {
            throw new BadCredentialsException("Signed gateway roles must not be null");
        }

        List<String> roleNames = Arrays.stream(roleHeader.split(",", -1))
                .map(String::trim)
                .filter(role -> !role.isEmpty() && !role.equals("N/A"))
                .toList();
        if (!ALLOWED_AUTHORITIES.containsAll(roleNames)) {
            throw new BadCredentialsException("The signed gateway supplied an unsupported authority");
        }
        return User.withUserDetails(knownUser)
                .authorities(roleNames.stream().map(SimpleGrantedAuthority::new).toList())
                .build();
    }
}
