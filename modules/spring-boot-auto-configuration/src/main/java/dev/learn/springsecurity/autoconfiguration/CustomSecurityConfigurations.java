package dev.learn.springsecurity.autoconfiguration;

import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
public class CustomSecurityConfigurations {

    @Bean
    @Profile("custom-security")
    SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
        // Merely declaring this bean makes Boot's default chain back off; chains are not merged.
        // EndpointRequest follows Actuator's configured base path rather than hard-coding /actuator.
        return http
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(EndpointRequest.to("health", "info")).permitAll()
                        .requestMatchers("/public").permitAll()
                        .anyRequest().authenticated())
                .formLogin(Customizer.withDefaults())
                .httpBasic(Customizer.withDefaults())
                .build();
    }

    @Bean
    @Profile("broken-narrow-chain")
    SecurityFilterChain brokenNarrowSecurityFilterChain(HttpSecurity http) throws Exception {
        // The chain only matches /private. Since its existence disables Boot's default chain,
        // requests like /public and /actuator/info match no chain and pass through unprotected.
        return http
                .securityMatcher("/private")
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults())
                .build();
    }
}
