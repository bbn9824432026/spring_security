package dev.learn.springsecurity.anonymous;

import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;

public class CustomAuthenticationTrustResolver extends AuthenticationTrustResolverImpl {

    @Override
    public boolean isAnonymous(Authentication authentication) {
        return super.isAnonymous(authentication) || authentication instanceof ServiceAccountAuthenticationToken;
    }
}
