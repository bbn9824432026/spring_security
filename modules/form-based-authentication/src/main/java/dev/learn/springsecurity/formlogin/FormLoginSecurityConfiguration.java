package dev.learn.springsecurity.formlogin;

import java.util.List;
import java.util.Set;

import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationEventPublisher;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.DefaultAuthenticationEventPublisher;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.DelegatingAuthenticationEntryPoint;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.authentication.session.CompositeSessionAuthenticationStrategy;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

@Configuration(proxyBeanMethods = false)
public class FormLoginSecurityConfiguration {

    /**
     * Supplies the encoder used both when demo passwords are stored and when
     * {@link DaoAuthenticationProvider} verifies a submitted password.
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        // The {id} prefix in the encoded value lets DelegatingPasswordEncoder select the matching encoder.
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * Demo identity store. A successful lookup returns the encoded password,
     * authorities, and account-state flags; a missing username throws
     * {@code UsernameNotFoundException}.
     */
    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        // The provider asks this service for the stored hash and authorities; this is not the login filter's job.
        return new InMemoryUserDetailsManager(
                User.withUsername("learner")
                        .password(passwordEncoder.encode("learnpass"))
                        .roles("USER")
                        .build(),
                User.withUsername("admin")
                        .password(passwordEncoder.encode("adminpass"))
                        .roles("ADMIN")
                        .build());
    }

    /**
     * Builds the password-checking provider used by our explicit
     * {@link ProviderManager}. It loads a user, checks account state and
     * credentials, and returns an authenticated token or throws an
     * {@code AuthenticationException}.
     *
     * <p>For {@code authenticate(UsernamePasswordAuthenticationToken)}, the
     * provider's work proceeds in this order:
     * <ol>
     *   <li>Load the record with {@code UserDetailsService.loadUserByUsername(username)}.
     *       A missing name becomes {@code BadCredentialsException} here because
     *       user-not-found details are hidden.</li>
     *   <li>Run pre-checks in order: locked → {@code LockedException},
     *       disabled → {@code DisabledException}, account expired →
     *       {@code AccountExpiredException}. A failed pre-check stops before
     *       the password is compared.</li>
     *   <li>Run {@code PasswordEncoder.matches(submittedPassword, storedHash)}.
     *       A mismatch raises {@code BadCredentialsException}; the submitted
     *       password is never compared as plain text.</li>
     *   <li>Run post-checks: expired credentials raise
     *       {@code CredentialsExpiredException}.</li>
     *   <li>Create the authenticated result with the loaded user and authorities.</li>
     * </ol>
     * Each failure is an {@code AuthenticationException}; the filter catches
     * it and calls the configured failure handler.
     */
    private static DaoAuthenticationProvider daoAuthenticationProvider(
            UserDetailsService userDetailsService, PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        // Unknown usernames use the same public failure response as incorrect passwords.
        provider.setHideUserNotFoundExceptions(true);
        return provider;
    }

    /**
     * Bridges authentication outcomes to Spring application events.
     * {@link ProviderManager} uses it for manager-level success/failure events;
     * the form filter also receives the publisher for its interactive success event.
     */
    @Bean
    AuthenticationEventPublisher authenticationEventPublisher(ApplicationEventPublisher eventPublisher) {
        // ProviderManager publishes AuthenticationSuccessEvent/FailureEvent through this bridge.
        return new DefaultAuthenticationEventPublisher(eventPublisher);
    }

    /**
     * Explicitly creates the authentication dispatcher and gives it exactly one
     * provider. It asks {@code supports(token.getClass())} before delegating;
     * because there is no parent manager, an unsupported token raises
     * {@code ProviderNotFoundException}. Provider lookup, account, and password
     * failures propagate as {@code AuthenticationException}s for the filter's
     * failure handler.
     */
    @Bean
    AuthenticationManager authenticationManager(
            UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder,
            AuthenticationEventPublisher eventPublisher) throws Exception {
        // ProviderManager iterates providers, asks supports(tokenType), then accepts the first non-null result.
        DaoAuthenticationProvider provider = daoAuthenticationProvider(userDetailsService, passwordEncoder);
        provider.afterPropertiesSet();
        ProviderManager manager = new ProviderManager(List.of(provider));
        manager.setAuthenticationEventPublisher(eventPublisher);
        manager.setEraseCredentialsAfterAuthentication(true);
        manager.afterPropertiesSet();
        return manager;
    }

    /**
     * Retains the original protected request in the HTTP session so the success
     * handler can return the browser there after login.
     */
    @Bean
    RequestCache requestCache() {
        return new HttpSessionRequestCache();
    }

    /**
     * Keeps the context available for request dispatches and persists it in the
     * session between browser requests. The login filter and security chain
     * share this exact repository instance.
     */
    @Bean
    SecurityContextRepository securityContextRepository() {
        // Keep a context available to this request and persist successful authentication in the HTTP session.
        return new DelegatingSecurityContextRepository(
                new RequestAttributeSecurityContextRepository(),
                new HttpSessionSecurityContextRepository());
    }

    /**
     * Stores the synchronizer token in the HTTP session; {@code CsrfFilter}
     * compares the submitted form token against this repository's token.
     */
    @Bean
    CsrfTokenRepository csrfTokenRepository() {
        return new HttpSessionCsrfTokenRepository();
    }

    /**
     * Runs after authentication succeeds: rotates the session ID to prevent
     * fixation, then removes the pre-login CSRF token so the next request gets
     * a fresh one.
     */
    @Bean
    SessionAuthenticationStrategy loginSessionAuthenticationStrategy(CsrfTokenRepository csrfTokenRepository) {
        // Rotate the session ID and invalidate the pre-login CSRF token after authentication succeeds.
        return new CompositeSessionAuthenticationStrategy(List.of(
                new ChangeSessionIdAuthenticationStrategy(),
                new CsrfAuthenticationStrategy(csrfTokenRepository)));
    }

    /**
     * Handles successful form authentication. A saved request takes precedence;
     * with no saved request, the custom handler chooses a fixed local destination
     * based on the user's role.
     */
    @Bean
    AuthenticationSuccessHandler authenticationSuccessHandler(RequestCache requestCache) {
        RoleBasedAuthenticationSuccessHandler handler = new RoleBasedAuthenticationSuccessHandler();
        // Preserve the framework's saved-request behavior; role routing is only the no-saved-request fallback.
        handler.setRequestCache(requestCache);
        return handler;
    }

    /**
     * Handles authentication exceptions after the filter clears the failed
     * authentication attempt, redirecting every failure to the same generic
     * message rather than disclosing whether the username exists.
     */
    @Bean
    AuthenticationFailureHandler authenticationFailureHandler() {
        SimpleUrlAuthenticationFailureHandler handler =
                new SimpleUrlAuthenticationFailureHandler("/login?error");
        handler.setUseForward(false);
        return handler;
    }

    /**
     * Starts authentication for anonymous requests: JSON receives 401 while
     * browser requests fall back to a redirect to {@code /login}. It does not
     * handle authenticated users who lack authority; that is the denied-handler path.
     */
    @Bean
    AuthenticationEntryPoint authenticationEntryPoint() {
        MediaTypeRequestMatcher jsonRequest = new MediaTypeRequestMatcher(MediaType.APPLICATION_JSON);
        // HeaderContentNegotiationStrategy treats a missing Accept header as */*; do not mistake that for JSON.
        jsonRequest.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        return DelegatingAuthenticationEntryPoint.builder()
                .defaultEntryPoint(new LoginUrlAuthenticationEntryPoint("/login"))
                .addEntryPointFor(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), jsonRequest)
                .build();
    }

    /**
     * Returns 403 for an authenticated request rejected by authorization.
     * Anonymous requests are handled earlier through the configured entry point.
     */
    @Bean
    AccessDeniedHandler accessDeniedHandler() {
        // This is the authenticated-but-forbidden path, distinct from the authentication entry point.
        return new AccessDeniedHandlerImpl();
    }

    /**
     * Builds the module's single filter chain. The form filter is explicitly
     * configured and inserted here; {@code HttpSecurity} still assembles the
     * supporting context, CSRF, exception-translation, authorization, anonymous,
     * and logout filters in their required order.
     *
     * @throws Exception if the filter chain cannot be built from this configuration
     */
    @Bean
    SecurityFilterChain formLoginChain(
            HttpSecurity http,
            AuthenticationManager authenticationManager,
            ApplicationEventPublisher eventPublisher,
            RequestCache requestCache,
            SecurityContextRepository securityContextRepository,
            CsrfTokenRepository csrfTokenRepository,
            SessionAuthenticationStrategy loginSessionAuthenticationStrategy,
            AuthenticationSuccessHandler authenticationSuccessHandler,
            AuthenticationFailureHandler authenticationFailureHandler,
            AuthenticationEntryPoint authenticationEntryPoint,
            AccessDeniedHandler accessDeniedHandler) throws Exception {

        UsernamePasswordAuthenticationFilter loginFilter = new UsernamePasswordAuthenticationFilter();
        loginFilter.setAuthenticationManager(authenticationManager);
        // Match POST /login only; the GET /login remains the MVC-rendered form page.
        loginFilter.setRequiresAuthenticationRequestMatcher(
                PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/login"));
        loginFilter.setUsernameParameter("username");
        loginFilter.setPasswordParameter("password");
        loginFilter.setAuthenticationDetailsSource(new WebAuthenticationDetailsSource());
        loginFilter.setSessionAuthenticationStrategy(loginSessionAuthenticationStrategy);
        loginFilter.setSecurityContextRepository(securityContextRepository);
        loginFilter.setAuthenticationSuccessHandler(authenticationSuccessHandler);
        loginFilter.setAuthenticationFailureHandler(authenticationFailureHandler);
        loginFilter.setApplicationEventPublisher(eventPublisher);
        loginFilter.afterPropertiesSet();

        http
                // Use the exact same manager and context repository as the manually-created login filter.
                .authenticationManager(authenticationManager)
                .securityContext(context -> context
                        .securityContextRepository(securityContextRepository))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository))
                .requestCache(cache -> cache
                        .requestCache(requestCache))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/login").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                // The filter's SessionAuthenticationStrategy performs the actual login-time fixation defense.
                .sessionManagement(session -> session
                        .sessionFixation(fixation -> fixation.changeSessionId()))
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login?logout")
                        .permitAll())
                // This is the one authentication filter for POST /login; formLogin() is intentionally not called.
                .addFilterAt(loginFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
