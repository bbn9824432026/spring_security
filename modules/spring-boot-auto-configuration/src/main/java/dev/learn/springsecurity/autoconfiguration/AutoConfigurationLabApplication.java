package dev.learn.springsecurity.autoconfiguration;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

// @SpringBootApplication opts in to Boot auto-configuration and component scanning.
// With no SecurityFilterChain bean, the security auto-configuration supplies the default chain.
@SpringBootApplication
public class AutoConfigurationLabApplication {

    public static void main(String[] args) {
        SpringApplication.run(AutoConfigurationLabApplication.class, args);
    }
}
