package dev.learn.springsecurity.preauth;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class PreAuthenticationLabController {

    @GetMapping("/api/public/ping")
    Map<String, String> publicPing() {
        return Map.of("status", "public");
    }

    @GetMapping("/api/me")
    Map<String, Object> currentIdentity(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        return Map.of(
                "name", authentication.getName(),
                "authenticationType", authentication.getClass().getSimpleName(),
                "authenticated", authentication.isAuthenticated(),
                "authorities", authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .sorted()
                        .toList());
    }

    @GetMapping("/api/admin/report")
    Map<String, String> adminReport(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        return Map.of("report", "approved", "user", authentication.getName());
    }
}
