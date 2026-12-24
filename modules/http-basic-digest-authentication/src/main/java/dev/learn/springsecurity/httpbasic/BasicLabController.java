package dev.learn.springsecurity.httpbasic;

import java.util.Map;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BasicLabController {

    @GetMapping("/api/public/ping")
    public Map<String, String> publicPing() {
        return Map.of("message", "pong");
    }

    @GetMapping("/api/data")
    public Map<String, Object> protectedData(Authentication authentication) {
        return identity(authentication);
    }

    @GetMapping("/api/admin/report")
    public Map<String, Object> adminReport(Authentication authentication) {
        return identity(authentication);
    }

    @GetMapping("/web/dashboard")
    public String webDashboard(Authentication authentication) {
        return "dashboard for " + authentication.getName();
    }

    private static Map<String, Object> identity(Authentication authentication) {
        return Map.of(
                "name", authentication.getName(),
                "authorities", authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList());
    }
}
