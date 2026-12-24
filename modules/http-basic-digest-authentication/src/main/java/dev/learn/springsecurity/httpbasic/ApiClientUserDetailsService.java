package dev.learn.springsecurity.httpbasic;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

public class ApiClientUserDetailsService implements UserDetailsService {

    private static final Logger log = LoggerFactory.getLogger(ApiClientUserDetailsService.class);

    private final Map<String, ApiClient> clients;
    private final AtomicInteger lookupCount = new AtomicInteger();

    public ApiClientUserDetailsService(PasswordEncoder passwordEncoder) {
        this.clients = Map.of(
                "api-reader", client("api-reader", "read-secret", passwordEncoder, true, false, "API_READ"),
                "api-admin", client(
                        "api-admin", "admin-secret", passwordEncoder, true, false,
                        "API_READ", "ROLE_API_ADMIN"),
                "inactive-client", client(
                        "inactive-client", "inactive-secret", passwordEncoder, false, false, "API_READ"),
                "expired-secret", client(
                        "expired-secret", "expired-secret", passwordEncoder, true, true, "API_READ"));
    }

    @Override
    public UserDetails loadUserByUsername(String clientId) throws UsernameNotFoundException {
        int currentLookup = lookupCount.incrementAndGet();
        log.debug("UserDetailsService lookup count={}", currentLookup);
        ApiClient client = clients.get(clientId);
        if (client == null) {
            throw new UsernameNotFoundException("API client not found");
        }
        // ProviderManager erases credentials on the returned UserDetails after authentication.
        // Return a fresh object so that credential erasure cannot corrupt the stored password hash.
        return User.withUsername(client.clientId())
                .password(client.encodedSecret())
                .authorities(client.authorities().toArray(String[]::new))
                .accountExpired(!client.active())
                .credentialsExpired(client.secretExpired())
                .build();
    }

    int lookupCount() {
        return lookupCount.get();
    }

    void resetLookupCount() {
        lookupCount.set(0);
    }

    private static ApiClient client(
            String clientId,
            String rawSecret,
            PasswordEncoder passwordEncoder,
            boolean active,
            boolean secretExpired,
            String... authorities) {
        return new ApiClient(
                clientId,
                passwordEncoder.encode(rawSecret),
                List.of(authorities),
                active,
                secretExpired);
    }

    private record ApiClient(
            String clientId,
            String encodedSecret,
            List<String> authorities,
            boolean active,
            boolean secretExpired) {
    }
}
