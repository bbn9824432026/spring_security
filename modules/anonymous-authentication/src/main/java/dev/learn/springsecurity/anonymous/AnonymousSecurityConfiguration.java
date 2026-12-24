package dev.learn.springsecurity.anonymous;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
public class AnonymousSecurityConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder passwordEncoder) {
        return new InMemoryUserDetailsManager(
                User.withUsername("member")
                        .password(passwordEncoder.encode("memberpass"))
                        .roles("USER")
                        .build());
    }

    @Bean
    @Profile("custom-trust-resolver")
    CustomAuthenticationTrustResolver customAuthenticationTrustResolver() {
        return new CustomAuthenticationTrustResolver();
    }

    @Bean
    @Profile("!guest-authorities & !anonymous-off & !no-entry-point & !custom-401 & !custom-trust-resolver & !chain-specific-guests & !unmatched-rule & !deny-all & !unsafe-early-filter")
    @Order(1)
    SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .requestMatchers("/user/**").hasRole("USER")
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults());
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("guest-authorities")
    @Order(1)
    SecurityFilterChain customGuestChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .requestMatchers("/catalog/**").hasAuthority("VIEW_CATALOG")
                        .requestMatchers("/user/**").hasRole("USER")
                        .anyRequest().authenticated())
                .anonymous(anonymous -> anonymous
                        .principal(new GuestPrincipal("guest", "Guest User"))
                        .authorities("ROLE_ANONYMOUS", "READ_PUBLIC_CONTENT", "VIEW_CATALOG")
                        .key("guest-profile-key"))
                .formLogin(Customizer.withDefaults());
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("anonymous-off")
    @Order(1)
    SecurityFilterChain anonymousDisabledChain(HttpSecurity http) throws Exception {
        return http
                .anonymous(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .requestMatchers("/user/**").hasRole("USER")
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .build();
    }

    @Bean
    @Profile("no-entry-point")
    @Order(1)
    SecurityFilterChain noLoginMechanismChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/public/**", "/probe/**").permitAll()
                .anyRequest().authenticated());
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("custom-401")
    @Order(1)
    SecurityFilterChain explicit401Chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("custom-trust-resolver")
    @Order(1)
    SecurityFilterChain customTrustResolverChain(
            HttpSecurity http,
            CustomAuthenticationTrustResolver trustResolver) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .requestMatchers("/user/**").hasRole("USER")
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .exceptionHandling(exception -> exception.withObjectPostProcessor(
                        new ObjectPostProcessor<ExceptionTranslationFilter>() {
                            @Override
                            public <O extends ExceptionTranslationFilter> O postProcess(O filter) {
                                filter.setAuthenticationTrustResolver(trustResolver);
                                return filter;
                            }
                        }));
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("unmatched-rule")
    @Order(1)
    SecurityFilterChain unmatchedRuleChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll())
                .formLogin(Customizer.withDefaults());
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("deny-all")
    @Order(1)
    SecurityFilterChain denyAllChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize.anyRequest().denyAll());
        return addAuditAfterAnonymous(http).build();
    }

    @Bean
    @Profile("unsafe-early-filter")
    @Order(1)
    SecurityFilterChain unsafeEarlyFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/public/**", "/probe/**").permitAll()
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .addFilterBefore(new UnsafeEarlyAuthenticationFilter(), AnonymousAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("chain-specific-guests")
    @Order(1)
    SecurityFilterChain apiGuestChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/api/**")
                .authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
                .anonymous(anonymous -> anonymous
                        .principal("apiGuest")
                        .authorities("ROLE_ANONYMOUS", "API_GUEST"))
                .addFilterAfter(new AccessAuditFilter(), AnonymousAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("chain-specific-guests")
    @Order(2)
    SecurityFilterChain webGuestChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/web/**")
                .authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
                .anonymous(anonymous -> anonymous
                        .principal("webGuest")
                        .authorities("ROLE_ANONYMOUS", "WEB_GUEST"))
                .addFilterAfter(new AccessAuditFilter(), AnonymousAuthenticationFilter.class)
                .build();
    }

    @Bean
    @Profile("chain-specific-guests")
    @Order(3)
    SecurityFilterChain fallbackChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .formLogin(Customizer.withDefaults());
        return addAuditAfterAnonymous(http).build();
    }

    private static HttpSecurity addAuditAfterAnonymous(HttpSecurity http) throws Exception {
        // This is a filter-chain instance, not a Filter bean: the servlet container must not register a duplicate.
        return http.addFilterAfter(new AccessAuditFilter(), AnonymousAuthenticationFilter.class);
    }
}
