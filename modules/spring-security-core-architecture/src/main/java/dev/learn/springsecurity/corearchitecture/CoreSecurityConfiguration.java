package dev.learn.springsecurity.corearchitecture;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;

@Configuration(proxyBeanMethods = false)
public class CoreSecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        // PasswordEncoder stores an encoded value; ProviderManager later erases submitted credentials.
        return new InMemoryUserDetailsManager(
                User.withUsername("user")
                        .password(passwordEncoder.encode("userpass"))
                        .roles("USER")
                        .build(),
                User.withUsername("admin")
                        .password(passwordEncoder.encode("adminpass"))
                        .roles("ADMIN")
                        .build(),
                User.withUsername("api-reader")
                        .password(passwordEncoder.encode("apipass"))
                        .authorities("API_READ")
                        .build());
    }

    @Bean
    @Profile("!broken-narrow-chain")
    @Order(1)
    SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
        // Chain matchers are considered in @Order sequence; only the first matching chain runs.
        return http
                .securityMatcher("/api/**")
                .authorizeHttpRequests(authorize -> authorize
                        .anyRequest().hasAuthority("API_READ"))
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(Customizer.withDefaults())
                .addFilterBefore(new ChainMarkerFilter("api"), AuthorizationFilter.class)
                .build();
    }

    @Bean
    @Profile("!broken-narrow-chain")
    @Order(2)
    SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/admin/**")
                .authorizeHttpRequests(authorize -> authorize
                        .anyRequest().hasRole("ADMIN"))
                .httpBasic(Customizer.withDefaults())
                .addFilterBefore(new ChainMarkerFilter("admin"), AuthorizationFilter.class)
                .build();
    }

    @Bean
    @Profile("!broken-narrow-chain")
    @Order(3)
    SecurityFilterChain applicationChain(HttpSecurity http) throws Exception {
        // This final chain is the catch-all, preventing unmatched application paths from going open.
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public").permitAll()
                        .anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults())
                .addFilterBefore(new ChainMarkerFilter("application"), AuthorizationFilter.class)
                .build();
    }

    @Bean
    @Profile("broken-narrow-chain")
    @Order(1)
    SecurityFilterChain brokenNarrowChain(HttpSecurity http) throws Exception {
        // Defining any chain disables Boot's default; this matcher intentionally leaves other paths open.
        return http
                .securityMatcher("/api/**")
                .authorizeHttpRequests(authorize -> authorize
                        .anyRequest().hasAuthority("API_READ"))
                .httpBasic(Customizer.withDefaults())
                .addFilterBefore(new ChainMarkerFilter("narrow-api"), AuthorizationFilter.class)
                .build();
    }
}
