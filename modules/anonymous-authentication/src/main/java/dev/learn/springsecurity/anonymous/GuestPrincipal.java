package dev.learn.springsecurity.anonymous;

import java.io.Serializable;

public record GuestPrincipal(String username, String displayName) implements Serializable {

    private static final long serialVersionUID = 1L;
}
