package dev.learn.springsecurity.formlogin;

import java.util.LinkedHashMap;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.DelegatingAuthenticationEntryPoint;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

@Configuration(proxyBeanMethods = false)
public class FormLoginSecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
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

    @Bean
    @Profile("!broken-fields & !role-success & !json-entrypoint")
    @Order(1)
    SecurityFilterChain formLoginChain(HttpSecurity http) throws Exception {
        return createFormLoginChain(http, false, null, null);
    }

    @Bean
    @Profile("broken-fields")
    @Order(1)
    SecurityFilterChain brokenFieldNamesChain(HttpSecurity http) throws Exception {
        // Deliberately expects different field names than the form sends.
        return createFormLoginChain(http, true, null, null);
    }

    @Bean
    @Profile("role-success")
    @Order(1)
    SecurityFilterChain customSuccessHandlerChain(
            HttpSecurity http,
            AuthenticationSuccessHandler roleBasedSuccessHandler) throws Exception {
        return createFormLoginChain(http, false, roleBasedSuccessHandler, null);
    }

    @Bean
    @Profile("json-entrypoint")
    AuthenticationEntryPoint contentNegotiatingAuthenticationEntryPoint() {
        LinkedHashMap<RequestMatcher, AuthenticationEntryPoint> entryPoints = new LinkedHashMap<>();
        entryPoints.put(
                new MediaTypeRequestMatcher(MediaType.APPLICATION_JSON),
                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED));
        DelegatingAuthenticationEntryPoint entryPoint = new DelegatingAuthenticationEntryPoint(entryPoints);
        // Browser requests keep the normal form-login redirect when no JSON matcher applies.
        entryPoint.setDefaultEntryPoint(new LoginUrlAuthenticationEntryPoint("/login"));
        return entryPoint;
    }

    @Bean
    @Profile("json-entrypoint")
    @Order(1)
    SecurityFilterChain jsonEntryPointChain(
            HttpSecurity http,
            AuthenticationEntryPoint contentNegotiatingAuthenticationEntryPoint) throws Exception {
        return createFormLoginChain(http, false, null, contentNegotiatingAuthenticationEntryPoint);
    }

    private SecurityFilterChain createFormLoginChain(
            HttpSecurity http,
            boolean brokenFieldNames,
            AuthenticationSuccessHandler successHandler,
            AuthenticationEntryPoint authenticationEntryPoint) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize
                        // The form page must be reachable before authentication starts.
                        .requestMatchers("/login").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .formLogin(form -> {
                    form.loginPage("/login")
                            // The filter consumes this POST before DispatcherServlet; no POST controller.
                            .loginProcessingUrl("/login")
                            // false keeps SavedRequestAwareAuthenticationSuccessHandler behavior.
                            .defaultSuccessUrl("/dashboard", false)
                            .failureUrl("/login?error")
                            .permitAll();
                    if (brokenFieldNames) {
                        // These names intentionally disagree with the HTML fields in the broken profile.
                        form.usernameParameter("email")
                                .passwordParameter("passwd");
                    }
                    // This replaces the saved-request-aware default handler only in the role-success profile.
                    if (successHandler != null) {
                        form.successHandler(successHandler);
                    }
                })
                .exceptionHandling(exception -> {
                    if (authenticationEntryPoint != null) {
                        exception.authenticationEntryPoint(authenticationEntryPoint);
                    }
                })
                .logout(logout -> logout
                        .logoutSuccessUrl("/login?logout")
                        .permitAll())
                .sessionManagement(session -> session
                        // Rotate the ID after authentication while retaining prior session attributes.
                        .sessionFixation(fixation -> fixation.changeSessionId()));
        return http.build();
    }
}
