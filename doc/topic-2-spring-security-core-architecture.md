# Topic 2 — Spring Security Core Architecture

**Source PDF:** `1. Spring_Security_Core_Architecture_Simple.md.pdf`  
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, with Spring Security's version managed by Boot. The PDF describes Security 6-era behavior; this lab uses the compatible modern `SecurityFilterChain` APIs on the current Boot baseline. Exact built-in filter lists can vary by version and enabled features.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** A browser sends bytes over a socket. Tomcat parses them into servlet request/response objects and invokes its registered filters before Spring MVC's `DispatcherServlet`. `DelegatingFilterProxy` is the container-side bridge; it looks up the Spring bean named `springSecurityFilterChain` and delegates the request to it. That bean is normally a `FilterChainProxy`. It applies the HTTP firewall, checks the ordered `SecurityFilterChain` matchers, and runs the first matching chain's filters. Authentication filters may create an unauthenticated `Authentication` token; an `AuthenticationManager` passes it to a supporting provider, which checks credentials. The resulting authenticated identity is placed in a `SecurityContext`. Later, authorization checks that identity's authorities. At request end, Spring Security clears the thread-bound context.

2. **What was difficult before.** In older or manually wired servlet applications, teams had to register the bridge, build the filter chain, choose authentication providers, and propagate the current identity themselves. A common concrete failure was registering the security chain for `/api/**` but forgetting a final chain, leaving `/admin/**` outside the security pipeline.

3. **The deeper mechanisms.**
   - `FilterChainProxy` uses first-match selection; it does not combine all matching chains. No matching chain means no configured Spring Security filters for that request (the firewall still runs).
   - `SecurityContextHolder` defaults to a `ThreadLocal` strategy. A request thread sees its own `SecurityContext`; an unrelated worker thread does not. Security's delegating executors capture the submitting context for a task and clear it afterward.
   - `ProviderManager` asks providers in order. A provider first declares whether it supports a token type; it can authenticate, abstain with `null`, or fail with an `AuthenticationException`. On success, credentials are erased by default.
   - `AuthorizationFilter` makes the authorization decision. `ExceptionTranslationFilter` catches authentication/authorization exceptions and invokes an `AuthenticationEntryPoint` or `AccessDeniedHandler`; it is not the component that denies access.

4. **How the parts fit.** Servlet filters are the request boundary; authentication creates the caller identity; authorization checks its authorities; and the context makes that identity available during the request. Interfaces such as `AuthenticationProvider`, `UserDetailsService`, and `SecurityFilterChain` let an app replace a piece without replacing the whole pipeline.

5. **Production traps.**
   - A narrow chain without a catch-all can leave unmatched paths open.
   - `permitAll()` skips an authorization denial, not the other filters in that chain.
   - `hasRole("ADMIN")` checks `ROLE_ADMIN`; `hasAuthority("ADMIN")` checks exactly `ADMIN`.
   - An anonymous caller commonly gets 401 with HTTP Basic or a login redirect with form login; an authenticated user lacking authority gets 403.
   - A plain `ThreadLocal` context does not cross into an arbitrary async task. `MODE_INHERITABLETHREADLOCAL` is not a general fix for pooled executors because worker threads are reused.

6. **How to observe it.** This lab puts an `X-Security-Chain` response header in each selected chain. Watch it with `curl -i`; a request with no matching chain has no header. The `/context-threads` endpoint compares the request thread, a raw worker, and a delegated worker. Enable `logging.level.org.springframework.security=DEBUG` to see Spring Security's selected chain and filter details.

## Part B — Hands-on lab

**Module:** `modules/spring-security-core-architecture/`. It adds three ordered chains (`/api/**`, `/admin/**`, and a final catch-all), an intentionally broken narrow-chain profile, in-memory demo identities, and a thread-context propagation probe.

### APIs, types, and commands in scope

| API / type / setting | Purpose |
|---|---|
| `DelegatingFilterProxy` | Servlet-container filter that resolves and delegates to a Spring bean. |
| `FilterChainProxy` | Applies the firewall and chooses the first matching security chain. |
| `HttpFirewall`, `StrictHttpFirewall` | Rejects suspicious or malformed servlet paths before a chain runs. |
| `SecurityFilterChain`, `RequestMatcher` | Pair a request-matching rule with an ordered filter list. |
| `@Order` | Sets chain precedence; lower order values are considered first. |
| `HttpSecurity` | Builder for a chain; `.build()` produces a `DefaultSecurityFilterChain`. |
| `securityMatcher(...)` | Chooses which requests a chain handles; not an authorization rule. |
| `authorizeHttpRequests(...)` | Configures authorization rules, evaluated in declaration order. |
| `requestMatchers(...)`, `permitAll()`, `authenticated()` | Match paths, allow them, or require an authenticated principal. |
| `hasRole("X")`, `hasAuthority("X")` | Check `ROLE_X` versus the exact authority string `X`. |
| `Authentication` | Current identity: principal, credentials, authorities, details, and authentication state. |
| `UsernamePasswordAuthenticationToken` | Carries submitted username/password before authentication and verified identity afterward. |
| `AuthenticationManager`, `ProviderManager` | Front door and usual implementation for coordinating authentication providers. |
| `AuthenticationProvider` | Authenticates token types it supports; can succeed, abstain, or fail. |
| `DaoAuthenticationProvider` | Checks a user from `UserDetailsService` with a `PasswordEncoder`. |
| `UserDetailsService`, `UserDetails` | Load a user and supply encoded password, authorities, and account flags. |
| `PasswordEncoder.encode/matches/upgradeEncoding` | Encode a password, verify it, and indicate whether a stored hash needs upgrading. |
| `PasswordEncoderFactories.createDelegatingPasswordEncoder()` | Creates a prefix-aware encoder such as `{bcrypt}...`. |
| `GrantedAuthority` | Represents a role or permission string attached to an authenticated identity. |
| `SecurityContext`, `SecurityContextHolder` | Hold and expose the request's `Authentication`. |
| `SecurityContextHolderStrategy` / `MODE_THREADLOCAL` | Pluggable storage strategy; thread-local is the normal servlet default. |
| `SecurityContextHolderFilter`, `SecurityContextRepository` | Load context for a request and clear it when processing completes. |
| `DelegatingSecurityContextExecutor` | Propagates the submitting context to a worker task and clears it afterward. |
| `SessionCreationPolicy.STATELESS` | Prevents the API chain from using an HTTP session for security context. |
| `ExceptionTranslationFilter` | Translates downstream authentication/access exceptions to an entry point or denied handler. |
| `AuthenticationEntryPoint`, `AccessDeniedHandler` | Handle unauthenticated access and authenticated-but-forbidden access, respectively. |
| `AuthorizationFilter`, `AuthorizationManager` | Perform request authorization using the configured rules. |
| `ChainMarkerFilter` (`OncePerRequestFilter`) | Lab-only observer that marks the chain that ran. |
| `WebSecurityCustomizer` / `web.ignoring()` | Bypasses the security filter chain entirely; reserve for truly static resources. |
| `@EnableWebSecurity` | Enables servlet security in plain Spring; Spring Boot normally enables it automatically. |
| `@EnableMethodSecurity` | Enables method annotations such as `@PreAuthorize`; detailed method security is a later topic. |
| `logging.level.org.springframework.security=DEBUG` | Logs chain selection and filter activity. |
| `mvn -f modules/<module>/pom.xml spring-boot:run` | Runs one lab module independently. |

Common filters include `SecurityContextHolderFilter`, `HeaderWriterFilter`, `CorsFilter`, `CsrfFilter`, `LogoutFilter`, `UsernamePasswordAuthenticationFilter`, `BasicAuthenticationFilter`, `AnonymousAuthenticationFilter`, `SessionManagementFilter`, `ExceptionTranslationFilter`, and `AuthorizationFilter`. `BearerTokenAuthenticationFilter` is present when resource-server JWT support is configured. The exact list/order depends on the Spring Security version and the features enabled; inspect the runtime logs rather than memorizing a fixed list.

Older code may use `WebSecurityConfigurerAdapter`, `authorizeRequests()`, `antMatchers()`, and `.and()`. The adapter and old matcher/configuration style were removed in Security 6; current code uses `SecurityFilterChain`, `authorizeHttpRequests()`, `requestMatchers()`, and the lambda DSL. The servlet API moved from `javax.servlet` to `jakarta.servlet`.

### Runnable code

Full source and tests:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/spring-security-core-architecture/pom.xml)
- [Security configuration and chains](../modules/spring-security-core-architecture/src/main/java/dev/learn/springsecurity/corearchitecture/CoreSecurityConfiguration.java)
- [Controller and context propagation probe](../modules/spring-security-core-architecture/src/main/java/dev/learn/springsecurity/corearchitecture/CoreArchitectureController.java)
- [Chain marker filter](../modules/spring-security-core-architecture/src/main/java/dev/learn/springsecurity/corearchitecture/ChainMarkerFilter.java)
- [Main application](../modules/spring-security-core-architecture/src/main/java/dev/learn/springsecurity/corearchitecture/CoreArchitectureLabApplication.java)
- [Normal-chain tests](../modules/spring-security-core-architecture/src/test/java/dev/learn/springsecurity/corearchitecture/CoreArchitectureTest.java)
- [Unmatched-chain tests](../modules/spring-security-core-architecture/src/test/java/dev/learn/springsecurity/corearchitecture/UnmatchedChainTrapTest.java)

The normal profile configures:

1. `@Order(1)`: `/api/**`, `API_READ` authority, stateless HTTP Basic.
2. `@Order(2)`: `/admin/**`, `ROLE_ADMIN` role, HTTP Basic.
3. `@Order(3)`: catch-all; `/public` is `permitAll`, all other paths require authentication.

The user store has `user/userpass` (`ROLE_USER`), `admin/adminpass` (`ROLE_ADMIN`), and `api-reader/apipass` (`API_READ`). These are throwaway lab credentials; the passwords are encoded by `DelegatingPasswordEncoder`. The `broken-narrow-chain` profile deliberately installs only an `/api/**` chain.

The `/context-threads` response is assembled by the source controller. A raw `CompletableFuture` worker reads no principal because its thread has a different `ThreadLocal`; a task submitted through `DelegatingSecurityContextExecutor` sees the request identity and has the context cleared after the task.

### Run and observe

Use the JDK 25 installation in this environment; the machine's default `java` is Java 17. Port 8080 is occupied here, so the example uses 18083.

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/spring-security-core-architecture/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18083 --logging.level.org.springframework.security=DEBUG'
```

In another terminal:

```bash
curl -i http://localhost:18083/public
# 200, X-Security-Chain: application, body: public

curl -i -u api-reader:apipass http://localhost:18083/api/whoami
# 200, X-Security-Chain: api; name is api-reader and authorities include API_READ.
# A current Spring Security build may also include FACTOR_PASSWORD for password authentication.

curl -i -u user:userpass http://localhost:18083/admin/whoami
# 403, X-Security-Chain: admin — authenticated, but lacks ROLE_ADMIN.

curl -i -u admin:adminpass http://localhost:18083/admin/whoami
# 200, X-Security-Chain: admin — authority includes ROLE_ADMIN.

curl -i -u user:userpass http://localhost:18083/context-threads
# JSON values: requestThread=user, rawWorker=none, delegatedWorker=user.
```

The API response does not set `JSESSIONID`; the API chain is stateless. `/public` still has the chain marker because `permitAll()` only changes the authorization decision; the other filters still run.

To reproduce the unmatched-chain bug, stop the app and start it with:

```bash
mvn -f modules/spring-security-core-architecture/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18084 --spring.profiles.active=broken-narrow-chain --logging.level.org.springframework.security=DEBUG'
```

Then `curl -i http://localhost:18084/public` returns **200** with no `X-Security-Chain` header. The path matched no chain. `/api/whoami` still enters the `narrow-api` chain.

### Try it yourself

1. Give the catch-all chain `@Order(1)` and move the API chain after it. Request `/api/whoami`; observe `X-Security-Chain: application` because the first matching chain wins.
2. In the API chain, change `hasAuthority("API_READ")` to `hasRole("API_READ")`. The `api-reader` request should now get 403: the role check expects `ROLE_API_READ`.
3. Remove the catch-all chain and request `/public`. It will pass without the chain marker, demonstrating why a final chain is essential.

**Files added:** the `spring-security-core-architecture` module POM, four production Java classes, and two test classes. The root `pom.xml` now includes the module.

**Verified:** the module tests and live HTTP checks pass on Java 25.0.1. The tests cover first-match chain selection, role versus authority checks, 401 versus 403, stateless API behavior, context cleanup/propagation, and the unmatched-chain failure.
