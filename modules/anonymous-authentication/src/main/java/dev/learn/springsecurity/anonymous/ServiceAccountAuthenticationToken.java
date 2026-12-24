package dev.learn.springsecurity.anonymous;

import java.util.List;

import org.springframework.security.authentication.AbstractAuthenticationToken;

public class ServiceAccountAuthenticationToken extends AbstractAuthenticationToken {

    public ServiceAccountAuthenticationToken() {
        super(List.of());
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return "";
    }

    @Override
    public Object getPrincipal() {
        return "batch-service";
    }
}
