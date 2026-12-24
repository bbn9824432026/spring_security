package dev.learn.springsecurity.anonymous;

import java.util.Map;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.CurrentSecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AnonymousLabController {

    private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

    @GetMapping("/public/hello")
    public String publicPage() {
        return "public";
    }

    @GetMapping("/user/home")
    public String userHome(Authentication authentication) {
        return "hello " + authentication.getName();
    }

    @GetMapping("/probe/personalized")
    public String personalized(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        if (trustResolver.isAnonymous(authentication)) {
            return "Hello, Guest! Please login for personalized content.";
        }
        return "Hello, " + authentication.getName() + "!";
    }

    @GetMapping("/catalog")
    public String catalog(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("VIEW_CATALOG"::equals)
                ? "catalog for guest or user with VIEW_CATALOG"
                : "catalog for authenticated user";
    }

    @GetMapping({"/probe/context", "/api/guest", "/web/guest"})
    public Map<String, Object> context(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        Object principal = authentication.getPrincipal();
        return Map.of(
                "authenticationType", authentication.getClass().getSimpleName(),
                "authenticatedFlag", authentication.isAuthenticated(),
                "credentialsNull", authentication.getCredentials() == null,
                "credentialsEmpty", "".equals(authentication.getCredentials()),
                "anonymous", trustResolver.isAnonymous(authentication),
                "principal", principal,
                "principalType", principal.getClass().getSimpleName(),
                "authorities", authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList());
    }

    @GetMapping("/probe/mvc-authentication")
    public Map<String, Object> mvcAuthentication(Authentication authentication) {
        if (authentication == null) {
            return Map.of("authenticationParameterNull", true);
        }
        return Map.of("authenticationParameterNull", false, "name", authentication.getName());
    }

    @GetMapping("/probe/java-check")
    public Map<String, Boolean> javaAuthenticationChecks() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        boolean naiveAuthenticated = authentication != null && authentication.isAuthenticated();
        boolean realAuthenticated = authentication != null
                && !trustResolver.isAnonymous(authentication)
                && authentication.isAuthenticated();
        return Map.of(
                "tokenAuthenticatedFlag", naiveAuthenticated,
                "realAuthenticatedPrincipal", realAuthenticated);
    }

    @GetMapping("/probe/method-authenticated")
    @PreAuthorize("isAuthenticated()")
    public String methodAuthenticated() {
        return "method allows authenticated and remember-me users";
    }

    @GetMapping("/probe/method-not-anonymous")
    @PreAuthorize("!isAnonymous()")
    public String methodNotAnonymous() {
        return "method excludes anonymous users";
    }

    @GetMapping("/probe/method-fully-authenticated")
    @PreAuthorize("isFullyAuthenticated()")
    public String methodFullyAuthenticated() {
        return "method requires full authentication";
    }

    @GetMapping("/probe/method-anonymous")
    @PreAuthorize("isAnonymous()")
    public String methodAnonymous() {
        return "method allows only anonymous users";
    }

    @GetMapping("/probe/method-role")
    @PreAuthorize("hasRole('USER')")
    public String methodRole() {
        return "role-protected method";
    }

    @GetMapping("/probe/method-admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String methodAdmin() {
        return "admin method";
    }

    @GetMapping("/probe/unsafe-name")
    public String unsafeName() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication.getName();
    }

    @GetMapping("/probe/unsafe-user-details-cast")
    public String unsafeUserDetailsCast(
            @CurrentSecurityContext(expression = "authentication") Authentication authentication) {
        UserDetails user = (UserDetails) authentication.getPrincipal();
        return user.getUsername();
    }
}
