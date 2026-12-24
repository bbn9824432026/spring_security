package dev.learn.springsecurity.httpbasic;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.www.BasicAuthenticationEntryPoint;
import tools.jackson.databind.ObjectMapper;

@Configuration(proxyBeanMethods = false)
@Profile("!boot-default")
public class BasicSecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        return new ApiClientUserDetailsService(passwordEncoder);
    }

    @Bean
    AccessDeniedHandler jsonAccessDeniedHandler(ObjectMapper objectMapper) {
        return new JsonAccessDeniedHandler(objectMapper);
    }

    @Bean
    @Profile("basic-challenge")
    BasicAuthenticationEntryPoint basicChallengeEntryPoint() {
        BasicAuthenticationEntryPoint entryPoint = new BasicAuthenticationEntryPoint();
        entryPoint.setRealmName("My Application API");
        return entryPoint;
    }

    @Bean
    @Profile("!stateful-basic & !basic-challenge & !mixed-login & !web-api-chains")
    @Order(1)
    SecurityFilterChain statelessJsonApiChain(
            HttpSecurity http,
            JsonAuthenticationEntryPoint jsonAuthenticationEntryPoint,
            AccessDeniedHandler jsonAccessDeniedHandler) throws Exception {
        return apiAuthorization(http)
                // Invalid credentials reach the Basic filter; missing credentials reach exception handling.
                // Wiring the same entry point in both places keeps both failures in the JSON API format.
                .httpBasic(basic -> basic.authenticationEntryPoint(jsonAuthenticationEntryPoint))
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(jsonAuthenticationEntryPoint)
                        .accessDeniedHandler(jsonAccessDeniedHandler))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                // This profile assumes explicit Authorization headers from non-browser API clients.
                .csrf(AbstractHttpConfigurer::disable)
                .build();
    }

    @Bean
    @Profile("basic-challenge")
    @Order(1)
    SecurityFilterChain challengeApiChain(
            HttpSecurity http,
            BasicAuthenticationEntryPoint basicChallengeEntryPoint,
            AccessDeniedHandler jsonAccessDeniedHandler) throws Exception {
        return apiAuthorization(http)
                .httpBasic(basic -> basic.authenticationEntryPoint(basicChallengeEntryPoint))
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(basicChallengeEntryPoint)
                        .accessDeniedHandler(jsonAccessDeniedHandler))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .build();
    }

    @Bean
    @Profile("stateful-basic")
    @Order(1)
    SecurityFilterChain statefulApiChain(
            HttpSecurity http,
            JsonAuthenticationEntryPoint jsonAuthenticationEntryPoint,
            AccessDeniedHandler jsonAccessDeniedHandler) throws Exception {
        // IF_REQUIRED is the default policy; spelling it out makes the session behavior observable.
        return apiAuthorization(http)
                .httpBasic(basic -> basic.authenticationEntryPoint(jsonAuthenticationEntryPoint))
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(jsonAuthenticationEntryPoint)
                        .accessDeniedHandler(jsonAccessDeniedHandler))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .build();
    }

    @Bean
    @Profile("mixed-login")
    @Order(1)
    SecurityFilterChain mixedBasicAndFormChain(HttpSecurity http) throws Exception {
        return apiAuthorization(http)
                // Spring negotiates a form redirect or Basic challenge from request characteristics.
                // This stateless teaching profile intentionally demonstrates that negotiation, not a persistent UI login.
                .formLogin(Customizer.withDefaults())
                .httpBasic(Customizer.withDefaults())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .build();
    }

    @Bean
    @Profile("web-api-chains")
    @Order(1)
    SecurityFilterChain statelessApiChain(
            HttpSecurity http,
            JsonAuthenticationEntryPoint jsonAuthenticationEntryPoint,
            AccessDeniedHandler jsonAccessDeniedHandler) throws Exception {
        return http
                // This higher-priority chain owns only API URLs; the next chain handles the browser UI.
                .securityMatcher("/api/**")
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/public/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("API_ADMIN")
                        .anyRequest().authenticated())
                .httpBasic(basic -> basic.authenticationEntryPoint(jsonAuthenticationEntryPoint))
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(jsonAuthenticationEntryPoint)
                        .accessDeniedHandler(jsonAccessDeniedHandler))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .build();
    }

    @Bean
    @Profile("web-api-chains")
    @Order(2)
    SecurityFilterChain statefulWebChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/login", "/public/**").permitAll()
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .build();
    }

    private static HttpSecurity apiAuthorization(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/api/public/**").permitAll()
                .requestMatchers("/api/admin/**").hasRole("API_ADMIN")
                .anyRequest().authenticated());
    }
}
