# Topic 1 — Spring Boot Security Auto-configuration

**Assumptions:** Java 25, Maven 3.9.2, Spring Boot 4.2.1. The source PDF is `22-Spring-Boot-Auto-Configuration.pdf`; it targets Boot 3 / Security 6, so this lab uses Boot 4.2.1's managed dependencies and current APIs instead. The root Maven POM manages the Boot version; each topic gets its own runnable module.

## Part A — Conceptual explanation

1. **What happens mechanically.** At startup, Spring reads the app's configuration and discovers beans. `@SpringBootApplication` enables auto-configuration; Boot's import selector loads auto-configuration candidates from `AutoConfiguration.imports`. Conditions on those candidates determine which bean definitions get registered. When the servlet server receives a request, it passes it through container filters. Spring Security's `FilterChainProxy` selects the first matching `SecurityFilterChain` and applies its filters before the request reaches the controller.

2. **What was difficult before.** Each application had to wire its own security chain, user store, and servlet-filter bridge. A chain could be configured correctly yet never run if the servlet container wasn't connected to it; a missed registration could leave routes unprotected.

3. **The deeper mechanism.** Conditions such as `@ConditionalOnClass` and `@ConditionalOnMissingBean` are evaluated during context creation. Your application's bean definitions can therefore make Boot's defaults back off. At request time, a `SecurityFilterChain`'s matcher decides whether that chain applies. If no chain matches, the request proceeds without that chain's security filters.

4. **How that implements auto-configuration.** Boot checks what is on the classpath and what your app has already defined, then supplies missing defaults. For a servlet app with Spring Security and no custom chain, the default chain protects requests.

5. **The trap.** A custom `SecurityFilterChain` replaces Boot's default chain; Boot does not merge them. A narrow `securityMatcher` can leave other routes—including exposed Actuator routes—outside every chain. The default user is configured separately, so a custom chain can still have Boot's generated-password warning.

6. **How to observe it.** Start with `--debug` and inspect the **CONDITIONS EVALUATION REPORT** to see which configurations matched or backed off. For request-level chain selection, enable `logging.level.org.springframework.security=DEBUG`. The lab also tests the results through HTTP requests and MockMvc.

## Part B — Hands-on lab

**Module:** `modules/spring-boot-auto-configuration/` — corresponding to PDF 22. Its runnable profiles show Boot's default chain, a correctly scoped custom chain, and a deliberately unsafe narrow chain.

### APIs and configuration in scope

| API / setting | Purpose |
|---|---|
| `@SpringBootApplication` | Primary app annotation; enables component scanning and auto-configuration. |
| `@EnableAutoConfiguration` | Enables Boot's auto-configuration mechanism; included by `@SpringBootApplication`. |
| `AutoConfigurationImportSelector` | Loads auto-configuration candidates during startup. |
| `AutoConfiguration.imports` | Resource listing auto-configuration candidates. |
| `@AutoConfiguration` | Marks an auto-configuration class, typically for a reusable library. |
| `@ConditionalOnClass` | Applies configuration only when a required class is present. |
| `@ConditionalOnMissingBean` | Supplies a default only when the app has not defined a matching bean. |
| `@ConditionalOnProperty` | Applies configuration only when a property has the required value. |
| `@ConditionalOnWebApplication` | Restricts configuration to a servlet or reactive web app. |
| `ServletWebSecurityAutoConfiguration` | Boot's servlet security defaults; backs off when you define a chain. |
| `UserDetailsServiceAutoConfiguration` | Provides the default in-memory user when its own conditions permit. |
| `SecurityFilterAutoConfiguration` | Connects Spring Security's filter proxy to the servlet container. |
| `SecurityFilterChain` | Defines a set of security filters and the requests they match. |
| `HttpSecurity` | Builds a chain with matchers, authorization rules, and login mechanisms. |
| `FilterChainProxy` | Selects the first matching Spring Security chain for a request. |
| `DelegatingFilterProxy` | Servlet-container filter that delegates to Spring's security filter bean. |
| `EndpointRequest.to(...)` | Matches Actuator endpoints using their configured base path. |
| `@Profile`, `@Order` | Selects environment-specific chains and controls their evaluation order. |
| `spring.security.user.name/password/roles` | Configures Boot's development in-memory user; don't store real credentials here. |
| `spring.security.filter.order` | Adjusts the container order of Spring Security's filter. |
| `spring.security.filter.dispatcher-types` | Configures which servlet dispatch types pass through the filter. |
| `spring.autoconfigure.exclude` / `exclude` | Excludes auto-configuration; excluding security can leave the app open. |
| `--debug` / `debug=true` | Prints Boot's condition evaluation report. |
| `logging.level.org.springframework.security=DEBUG` | Logs Spring Security's request and filter-chain decisions. |
| `management.endpoints.web.exposure.include` | Controls which Actuator endpoints are exposed over HTTP. |
| `mvn -f modules/<module>/pom.xml spring-boot:run` | Runs one topic module independently. |

### Runnable code

The full project files are in the workspace: [root `pom.xml`](../pom.xml), [module `pom.xml`](../modules/spring-boot-auto-configuration/pom.xml), [application class](../modules/spring-boot-auto-configuration/src/main/java/dev/learn/springsecurity/autoconfiguration/AutoConfigurationLabApplication.java), [controller](../modules/spring-boot-auto-configuration/src/main/java/dev/learn/springsecurity/autoconfiguration/LabController.java), [security profiles](../modules/spring-boot-auto-configuration/src/main/java/dev/learn/springsecurity/autoconfiguration/CustomSecurityConfigurations.java), and [Actuator settings](../modules/spring-boot-auto-configuration/src/main/resources/application.properties).

The app exposes `/public` and `/private`. With no security profile, it defines **no** `SecurityFilterChain`, so Boot's default applies. The `custom-security` profile defines a catch-all chain and explicitly permits only `/public` and the selected Actuator endpoints. The `broken-narrow-chain` profile matches only `/private`; its existence disables Boot's default chain, leaving unmatched requests unprotected.

```java
@SpringBootApplication
public class AutoConfigurationLabApplication {
    public static void main(String[] args) {
        SpringApplication.run(AutoConfigurationLabApplication.class, args);
    }
}
```

```java
@RestController
public class LabController {
    @GetMapping("/public")
    public String publicEndpoint() {
        return "public";
    }

    @GetMapping("/private")
    public String privateEndpoint() {
        return "private";
    }
}
```

```java
@Configuration(proxyBeanMethods = false)
public class CustomSecurityConfigurations {

    @Bean
    @Profile("custom-security")
    SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
        // Declaring this bean makes Boot's default chain back off; the chains are not merged.
        // EndpointRequest follows Actuator's configured base path instead of hard-coding it.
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
        // This chain matches only /private. Its presence disables Boot's default chain,
        // so /public and /actuator/info match no chain and proceed unprotected.
        return http
                .securityMatcher("/private")
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults())
                .build();
    }
}
```

`application.properties` exposes only `health` and `info`:

```properties
management.endpoints.web.exposure.include=health,info
```

Three test classes cover default security, the custom chain and the narrow-chain failure. They verify nine cases, including that replacing the chain does **not** remove Boot's default user configuration.

### Run and observe

In this environment, Java 25 is installed at `/usr/lib/jvm/jdk-25.0.1`; the default `java` is Java 17. Port 8080 is occupied here, so these commands use 18080–18082.

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/spring-boot-auto-configuration/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18080 --spring.security.user.name=learner --spring.security.user.password=labpass'
```

In a second terminal, the expected default behavior is:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' http://localhost:18080/public
# 401 — default chain requires authentication

curl -sS -u learner:labpass -w '\n%{http_code}\n' http://localhost:18080/public
# public
# 200 — Boot's in-memory user authenticates

curl -sS -o /dev/null -w '%{http_code}\n' http://localhost:18080/actuator/info
# 401 — Actuator is covered by the default security
```

Stop the app with Ctrl-C. Run the correct custom chain on another port:

```bash
mvn -f modules/spring-boot-auto-configuration/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18081 --spring.profiles.active=custom-security --spring.security.user.name=learner --spring.security.user.password=labpass'
```

Expected: `/public` returns `public` with **200**; anonymous `/private` returns **401**; authenticated `/private` returns `private` with **200**; `/actuator/health` and `/actuator/info` return **200**. This demonstrates that the custom chain owns the rules, including Actuator.

To reproduce the failure, stop that app and run:

```bash
mvn -f modules/spring-boot-auto-configuration/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18082 --spring.profiles.active=broken-narrow-chain'
```

Expected: anonymous `/private` returns **401**, but `/public` and `/actuator/info` return **200**. Those paths match no configured chain, so the request reaches the app without the chain's security filters.

To inspect Boot's startup decisions, add `--debug` to any profile's arguments. Look for positive and negative matches in the conditions report; in the narrow-chain profile, the user-details auto-configuration can still match even though the default web chain backed off.

### Try it yourself

1. Run `custom-security` without the `spring.security.user.*` arguments. Observe that Boot still logs a generated password: user-store and chain auto-configuration are separate.
2. Change the narrow matcher from `/private` to `/api/**`, then request `/public` and `/actuator/info`; observe that neither request is covered.
3. Set `management.endpoints.web.base-path=/manage` in the custom profile and request `/manage/health`. `EndpointRequest` continues to match it without a hard-coded path change.

**Files added:** root `pom.xml` and `.gitignore`; module POM; application and controller classes; security-profile configuration; Actuator properties; three focused test classes.

**Verified:** `mvn -f pom.xml test` passes on Java 25.0.1 — 9 tests, 0 failures. Live HTTP checks also confirmed the default and custom-chain responses.
