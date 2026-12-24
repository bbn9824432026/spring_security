package dev.learn.springsecurity.corearchitecture;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.ForkJoinPool;

import org.springframework.security.concurrent.DelegatingSecurityContextExecutor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CoreArchitectureController {

    @GetMapping("/public")
    public String publicEndpoint() {
        return "public";
    }

    @GetMapping("/whoami")
    public Map<String, Object> whoAmI(Authentication authentication) {
        return identity(authentication);
    }

    @GetMapping("/api/whoami")
    public Map<String, Object> apiIdentity(Authentication authentication) {
        return identity(authentication);
    }

    @GetMapping("/admin/whoami")
    public Map<String, Object> adminIdentity(Authentication authentication) {
        return identity(authentication);
    }

    @GetMapping("/context-threads")
    public Map<String, String> contextAcrossThreads(Authentication requestAuthentication) {
        // SecurityContextHolder is ThreadLocal by default: a raw worker sees no request identity.
        String rawWorker = CompletableFuture
                .supplyAsync(CoreArchitectureController::currentPrincipalName, ForkJoinPool.commonPool())
                .join();

        // This executor captures the submitting context and installs/clears it around the worker task.
        Executor delegatedExecutor = new DelegatingSecurityContextExecutor(ForkJoinPool.commonPool());
        String delegatedWorker = CompletableFuture
                .supplyAsync(CoreArchitectureController::currentPrincipalName, delegatedExecutor)
                .join();

        return Map.of(
                "requestThread", requestAuthentication.getName(),
                "rawWorker", rawWorker,
                "delegatedWorker", delegatedWorker);
    }

    private static Map<String, Object> identity(Authentication authentication) {
        return Map.of(
                "name", authentication.getName(),
                "authorities", authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList());
    }

    private static String currentPrincipalName() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication == null ? "none" : authentication.getName();
    }
}
