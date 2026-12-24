package dev.learn.springsecurity.preauth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.AuthenticationUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UserDetailsByNameServiceWrapper;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationProvider;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.authentication.preauth.RequestHeaderAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.NullRequestCache;

@Configuration(proxyBeanMethods = false)
public class PreAuthenticationSecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        return new InMemoryUserDetailsManager(
                User.withUsername("alice")
                        .password(passwordEncoder.encode("unused"))
                        .roles("USER")
                        .build(),
                User.withUsername("admin")
                        .password(passwordEncoder.encode("unused"))
                        .roles("USER", "ADMIN")
                        .build(),
                User.withUsername("bob")
                        .password(passwordEncoder.encode("unused"))
                        .roles("USER")
                        .build(),
                User.withUsername("blocked")
                        .password(passwordEncoder.encode("unused"))
                        .disabled(true)
                        .roles("USER")
                        .build());
    }

    @Bean
    @Profile("!signed-gateway & !x509 & !jee")
    AuthenticationManager preAuthenticationManager(UserDetailsService userDetailsService) {
        PreAuthenticatedAuthenticationProvider provider = new PreAuthenticatedAuthenticationProvider();
        // The provider trusts the upstream identity but still loads local permissions and checks account status.
        provider.setPreAuthenticatedUserDetailsService(
                new UserDetailsByNameServiceWrapper<>(userDetailsService));
        provider.afterPropertiesSet();
        return new ProviderManager(provider);
    }

    @Bean
    @Profile("signed-gateway")
    HmacSignatureVerifier hmacSignatureVerifier(
            @Value("${lab.gateway.hmac-secret:local-development-only-secret-value-change-me}") String secret) {
        return new HmacSignatureVerifier(secret);
    }

    @Bean
    @Profile("signed-gateway")
    AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> signedGatewayUserDetailsService(
            UserDetailsService userDetailsService) {
        return new SignedGatewayUserDetailsService(userDetailsService);
    }

    @Bean
    @Profile("signed-gateway")
    AuthenticationManager signedGatewayAuthenticationManager(
            AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> signedGatewayUserDetailsService) {
        PreAuthenticatedAuthenticationProvider provider = new PreAuthenticatedAuthenticationProvider();
        provider.setPreAuthenticatedUserDetailsService(signedGatewayUserDetailsService);
        provider.afterPropertiesSet();
        return new ProviderManager(provider);
    }

    @Bean
    @Profile("!signed-gateway & !x509 & !jee & !stateful & !principal-change & !strict-missing")
    @Order(1)
    SecurityFilterChain statelessHeaderChain(
            HttpSecurity http,
            AuthenticationManager preAuthenticationManager) throws Exception {
        // The filter's default repository is session-backed, so set NullSecurityContextRepository explicitly.
        RequestHeaderAuthenticationFilter filter = headerFilter(
                preAuthenticationManager, new NullSecurityContextRepository(), false);
        return apiChain(http)
                .csrf(AbstractHttpConfigurer::disable)
                .securityContext(context -> context
                        .securityContextRepository(new NullSecurityContextRepository()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("strict-missing")
    @Order(1)
    SecurityFilterChain strictMissingHeaderChain(
            HttpSecurity http,
            AuthenticationManager preAuthenticationManager) throws Exception {
        RequestHeaderAuthenticationFilter filter = headerFilter(
                preAuthenticationManager, new NullSecurityContextRepository(), true);
        return apiChain(http)
                .csrf(AbstractHttpConfigurer::disable)
                .securityContext(context -> context
                        .securityContextRepository(new NullSecurityContextRepository()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("signed-gateway")
    @Order(1)
    SecurityFilterChain signedGatewayChain(
            HttpSecurity http,
            AuthenticationManager signedGatewayAuthenticationManager,
            HmacSignatureVerifier verifier) throws Exception {
        SignedGatewayPreAuthenticationFilter filter = new SignedGatewayPreAuthenticationFilter(verifier);
        filter.setAuthenticationManager(signedGatewayAuthenticationManager);
        filter.setSecurityContextRepository(new NullSecurityContextRepository());
        filter.setContinueFilterChainOnUnsuccessfulAuthentication(true);
        filter.afterPropertiesSet();
        return apiChain(http)
                .csrf(AbstractHttpConfigurer::disable)
                .securityContext(context -> context
                        .securityContextRepository(new NullSecurityContextRepository()))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("stateful")
    @Order(1)
    SecurityFilterChain statefulHeaderChain(
            HttpSecurity http,
            AuthenticationManager preAuthenticationManager) throws Exception {
        HttpSessionSecurityContextRepository repository = new HttpSessionSecurityContextRepository();
        RequestHeaderAuthenticationFilter filter = headerFilter(preAuthenticationManager, repository, false);
        filter.setCheckForPrincipalChanges(false);
        return apiChain(http)
                .securityContext(context -> context.securityContextRepository(repository))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("principal-change")
    @Order(1)
    SecurityFilterChain principalChangeHeaderChain(
            HttpSecurity http,
            AuthenticationManager preAuthenticationManager) throws Exception {
        HttpSessionSecurityContextRepository repository = new HttpSessionSecurityContextRepository();
        RequestHeaderAuthenticationFilter filter = headerFilter(preAuthenticationManager, repository, false);
        filter.setCheckForPrincipalChanges(true);
        filter.setInvalidateSessionOnPrincipalChange(true);
        return apiChain(http)
                .securityContext(context -> context.securityContextRepository(repository))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("x509")
    @Order(1)
    SecurityFilterChain x509Chain(HttpSecurity http, UserDetailsService userDetailsService) throws Exception {
        return apiChain(http)
                .x509(x509 -> x509
                        // The container validates the certificate; Spring extracts CN and performs local lookup.
                        .subjectPrincipalRegex("CN=(.*?)(?:,|$)")
                        .userDetailsService(userDetailsService))
                .build();
    }

    @Bean
    @Profile("jee")
    @Order(1)
    SecurityFilterChain containerAuthenticationChain(HttpSecurity http) throws Exception {
        return apiChain(http)
                // mappableRoles("USER") maps to ROLE_USER and is checked through request.isUserInRole(...).
                .jee(jee -> jee.mappableRoles("USER", "ADMIN"))
                .build();
    }

    private static HttpSecurity apiChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/public/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .requestCache(cache -> cache.requestCache(new NullRequestCache()));
    }

    private static RequestHeaderAuthenticationFilter headerFilter(
            AuthenticationManager authenticationManager,
            SecurityContextRepository repository,
            boolean exceptionIfHeaderMissing) {
        RequestHeaderAuthenticationFilter filter = new RequestHeaderAuthenticationFilter();
        filter.setPrincipalRequestHeader("X-Authenticated-User");
        filter.setExceptionIfHeaderMissing(exceptionIfHeaderMissing);
        filter.setAuthenticationManager(authenticationManager);
        filter.setSecurityContextRepository(repository);
        filter.setContinueFilterChainOnUnsuccessfulAuthentication(true);
        // This is a manually created filter, so Spring does not invoke its lifecycle callback for us.
        filter.afterPropertiesSet();
        return filter;
    }
}
