# Topic 5 — Anonymous Authentication

**Source PDF:** `4. Anonymous_Authentication_Simple.md.pdf`
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, Spring Security 7.2.1 as managed by Boot. This module continues the `SecurityFilterChain`, session-context, and exception-translation behavior from Topics 2–4.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** At the start of a servlet request, `SecurityContextHolderFilter` makes a `SecurityContext` available to the request thread. The configured login filters get an opportunity to set an `Authentication` from a real credential. Near the end of those authentication filters, `AnonymousAuthenticationFilter` checks whether `SecurityContextHolder.getContext().getAuthentication()` is still `null`. Only then does it create an `AnonymousAuthenticationToken`, put it in a fresh context, and continue the chain. That token is request-local; the anonymous filter does not save it to an HTTP session. Later, `AuthorizationFilter` evaluates the route rule. If access is denied, `ExceptionTranslationFilter` asks `AuthenticationTrustResolver` whether the current token represents an anonymous or remember-me caller, and chooses an `AuthenticationEntryPoint` or `AccessDeniedHandler`.

2. **What was difficult before.** Without a standard anonymous state, some filters would leave the context `null`, others would invent different guest objects, and every controller would need its own null checks. Exception handling could not reliably tell "a visitor who needs to log in" from "a logged-in user who lacks a permission." Spring Security's typed anonymous token gives the chain a consistent visitor state without making that visitor a real logged-in user.

3. **The deeper mechanism.** `AnonymousAuthenticationFilter` extends `GenericFilterBean` and runs after configured authentication filters, not before them. Its central condition is `authentication == null`: the first authentication already in the context wins, so a real login is not overwritten. The default token has principal `"anonymousUser"`, authority `ROLE_ANONYMOUS`, and `isAuthenticated() == true`; "authenticated" here means the token is a complete trusted token, not that a human proved an identity. Its key is hashed into the token; `AnonymousAuthenticationProvider` checks that key hash. Spring generates a key for the filter/provider pair by default; changing it on restart does not invalidate a saved anonymous identity because the token is not saved. This key is an internal consistency check, not an external identity credential. In Spring Security 7.2.1, the token's credentials are an empty string, not `null` as stated in the PDF, so code should not rely on that version-sensitive detail.

   This also explains a surprising expression difference: plain Java `authentication.isAuthenticated()` returns true for the anonymous token, while SpEL's `isAuthenticated()` is defined as `!isAnonymous()` and excludes it. `AuthenticationTrustResolverImpl` is the appropriate Java helper when distinguishing anonymous and remember-me tokens. `isFullyAuthenticated()` excludes both anonymous and remember-me authentication.

4. **How the concept works.** Anonymous authentication supplies a typed "visitor" identity to authorization and application code while preserving the distinction between public access and a real login. `permitAll()` still runs the filter chain and still has an anonymous token; it only tells authorization to allow that request. Anonymous authorities are ordinary authorities, so a guest can be granted a narrowly scoped permission such as `VIEW_CATALOG`. Real users do not inherit that guest-only authority.

5. **The traps.**
   - Do not use plain Java `auth.isAuthenticated()` to test whether a person logged in. Use `AuthenticationTrustResolver.isAnonymous`, or check the token type and its authenticated flag.
   - A controller's `Authentication` parameter can be `null` for anonymous callers even while `SecurityContextHolder` contains an `AnonymousAuthenticationToken`. Use `@CurrentSecurityContext(expression = "authentication")` when the endpoint needs the actual context token, and verify MVC argument behavior on the Spring version in use.
   - The default anonymous principal is a `String`, not `UserDetails`; casting it blindly causes `ClassCastException`.
   - The anonymous filter does not save its token, but a form-login `RequestCache` can still create an HTTP session for a protected request so it can remember the original URL. A session cookie on that redirect does not mean the anonymous token was persisted.
   - Turning anonymous support off removes the stable visitor token. Code that calls `getName()` without checking for `null` can throw an NPE; SpEL `isAnonymous()` no longer identifies that visitor.
   - A URL not matched by any `authorizeHttpRequests` rule is denied in this Spring Security version. Add a deliberate catch-all; do not assume an omitted route is public. Older `authorizeRequests` behavior differed. `denyAll()` refuses real users as well as visitors.
   - No form login or Basic challenge means a visitor's failed authenticated rule can default to 403 via `Http403ForbiddenEntryPoint`, not 401. Configure an entry point when an API contract requires 401.
   - A broad MVC `@ExceptionHandler(Exception.class)` can catch a method-security `AccessDeniedException` before it returns through `ExceptionTranslationFilter`, changing the expected redirect/401/403 into a 500.
   - A servlet `Filter` marked `@Component` can be auto-registered by Boot outside the security chain and then added again inside it. Use a plain filter instance with `addFilterAfter`, or disable servlet-container registration with a `FilterRegistrationBean`. `@Order` on a filter bean is not a substitute for ordering it within `SecurityFilterChain`.
   - Custom trust-resolver rules alter the 401-versus-403 decision. Treating a service token as anonymous is unusual and should be deliberate.

6. **How to observe it.** Request `/public/hello`: the audit filter added after the anonymous filter reports `X-Audit-Authentication: anonymous`, while no `JSESSIONID` is created. Inspect `/probe/context` and `/probe/java-check` to see the token type, principal, authority, and Java authenticated flag. The filter-order test reads the actual built chain and asserts form login < anonymous < audit < exception translation < authorization. Separate profiles reproduce guest-only authority, no-entry-point 403, explicit 401, anonymous-off NPE, and method-security outcomes for remember-me versus full authentication.

## Part B — Hands-on lab

**Module:** `modules/anonymous-authentication/`. It has a default form-login chain and isolated profiles for custom guest identity/authorities, disabled anonymous support, no entry point, explicit 401, a custom trust resolver, chain-specific guest identities, unmatched/deny-all rules, an intentionally unsafe early filter, and a deliberately broken catch-all MVC exception handler. Anonymous support is enabled by default unless the `anonymous-off` profile is selected.

### APIs, types, settings, and commands in scope

| API / type / setting | Purpose |
|---|---|
| `AnonymousAuthenticationFilter` | Adds a visitor token only when the current context has no authentication; it extends `GenericFilterBean`. |
| `AnonymousAuthenticationToken` | Carries anonymous principal, authorities, key hash, and trusted-token status. |
| `AnonymousAuthenticationProvider` | Verifies that an anonymous token's key hash matches the provider key. |
| `AnonymousConfigurer` / `http.anonymous(...)` | Configures guest principal, authorities, key, or disables anonymous support. |
| `principal(...)` | Sets the guest principal; the default is the string `"anonymousUser"`. |
| `authorities(...)` | Sets authorities on the anonymous token; visitors can pass matching `hasAuthority(...)` rules. |
| `key(...)` | Sets the secret key hashed into anonymous tokens; defaults are generated for the filter/provider pair. |
| `http.anonymous(AbstractHttpConfigurer::disable)` | Disables the token; application code must then tolerate a null authentication. |
| `SecurityContext`, `SecurityContextHolder` | Store the current request authentication, normally against the request thread. |
| `SecurityContextHolderFilter` | Loads/creates the request context and arranges cleanup after the request. |
| `SecurityContextRepository` | Controls whether a context is loaded/saved across requests; anonymous tokens are not saved to the session. |
| `Authentication` | Exposes principal, credentials, authorities, and the token's `isAuthenticated()` flag. |
| `UsernamePasswordAuthenticationFilter`, `BasicAuthenticationFilter`, `BearerTokenAuthenticationFilter`, `RememberMeAuthenticationFilter` | Configured authentication filters that get an opportunity to establish a real identity before the anonymous filter fills an empty context. |
| `SessionManagementFilter` | Session-related filter whose position relative to anonymous handling can vary with the configured security features. |
| `AuthenticationTrustResolver`, `AuthenticationTrustResolverImpl` | Identify anonymous and remember-me tokens for authorization/exception decisions. |
| `RememberMeAuthenticationToken` | Represents a remembered login; it is authenticated but not fully authenticated. |
| `AnonymousAuthenticationToken.isAuthenticated()` | Returns true for a built anonymous token; it does not prove a human identity. |
| `SecurityExpressionRoot.isAnonymous()` | SpEL predicate for anonymous callers. |
| SpEL `isAuthenticated()` / `!isAnonymous()` | Exclude anonymous callers; these differ from plain Java `Authentication.isAuthenticated()`. |
| SpEL `isFullyAuthenticated()` | Excludes both anonymous and remember-me callers. |
| SpEL `isRememberMe()` | Identifies a remember-me authentication without treating it as anonymous. |
| SpEL `hasRole('USER')`, `hasAuthority('VIEW_CATALOG')` | Match role/authority strings, including authorities intentionally assigned to guests. |
| `@PreAuthorize(...)` | Applies method-level authorization through Spring AOP proxies. |
| `@EnableMethodSecurity` | Enables method annotations such as `@PreAuthorize`. |
| `@CurrentSecurityContext(expression = "authentication")` | Injects the context's actual authentication, including an anonymous token. |
| MVC `Authentication` parameter | Resolved through the servlet request principal and may be null for anonymous callers. |
| `ExceptionTranslationFilter` | Catches downstream authentication/access exceptions and chooses an entry point or denied handler. |
| `Http403ForbiddenEntryPoint` | Default visitor response when no form-login or Basic entry point is configured. |
| `HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)` | Explicitly returns 401 when an API wants that behavior without a Basic challenge. |
| `AccessDeniedHandler` | Handles authenticated callers who lack authority, normally with 403. |
| `AnonymousAuthenticationException`, `AccessDeniedException` | Represent authentication and authorization denial paths, respectively. |
| `AuthenticationCredentialsNotFoundException` | Can arise when anonymous support is disabled and an authenticated rule sees no token; the entry point still handles the authentication failure. |
| `AuthorizationFilter` | Applies route rules; unmatched requests are denied in `authorizeHttpRequests`. |
| `permitAll()`, `denyAll()`, `authenticated()` | Allow everyone, deny everyone, or require a non-anonymous authentication according to the authorization manager. |
| `GenericFilterBean` | Generic servlet-filter base class used by `AnonymousAuthenticationFilter`. |
| `OncePerRequestFilter` | Base for the lab audit filter; prevents nested execution with a request marker. |
| `addFilterAfter(...)`, `addFilterBefore(...)`, `addFilterAt(...)` | Place a custom filter inside Spring Security's chain relative to known filters. |
| `FilterRegistrationBean` | Can disable the servlet-container auto-registration of a `Filter` bean already placed in Spring Security's chain. |
| `ObjectPostProcessor` | Customizes an object built by Spring Security; used here to set the trust resolver on `ExceptionTranslationFilter`. |
| `@Order` | Establishes precedence among `SecurityFilterChain` beans, not order for arbitrary servlet filters. |
| `@ExceptionHandler(Exception.class)` | Broad MVC exception handling can intercept method-security denial before filter exception translation. |
| `mvn -f modules/anonymous-authentication/pom.xml spring-boot:run` | Runs this topic module independently. |

### Runnable code and source map

The complete source is in the workspace:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/anonymous-authentication/pom.xml)
- [Application entry point](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/AnonymousAuthenticationLabApplication.java)
- [Security chains and profiles](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/AnonymousSecurityConfiguration.java)
- [Demo endpoints and method-security expressions](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/AnonymousLabController.java)
- [Serializable custom guest principal](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/GuestPrincipal.java)
- [Audit filter installed after anonymous authentication](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/AccessAuditFilter.java)
- [Deliberately unsafe filter installed before anonymous authentication](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/UnsafeEarlyAuthenticationFilter.java)
- [Custom trust resolver](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/CustomAuthenticationTrustResolver.java)
- [Service-account token used by that resolver](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/ServiceAccountAuthenticationToken.java)
- [Intentionally broken catch-all MVC advice](../modules/anonymous-authentication/src/main/java/dev/learn/springsecurity/anonymous/BrokenGlobalExceptionAdvice.java)
- [Default anonymous token, Java checks, method security, and MVC argument tests](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/AnonymousDefaultBehaviorTest.java)
- [Guest principal and authority tests](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/GuestAuthorityProfileTest.java)
- [Remember-me versus full-authentication tests](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/RememberMeMethodSecurityTest.java)
- [Provider key and real filter-order tests](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/AnonymousKeyAndFilterOrderTest.java)
- [Default 403 with no authentication mechanism](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/NoAuthenticationMechanismTest.java)
- [Explicit 401 entry-point test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/Explicit401EntryPointTest.java)
- [Anonymous-disabled null/NPE test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/AnonymousDisabledProfileTest.java)
- [Custom trust-resolver test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/CustomTrustResolverTest.java)
- [Different guest per chain test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/ChainSpecificGuestsTest.java)
- [Unmatched authorization rule test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/UnmatchedRuleProfileTest.java)
- [Deny-all rule test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/DenyAllProfileTest.java)
- [Catch-all exception advice failure test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/BrokenGlobalExceptionAdviceTest.java)
- [Early-filter null/NPE test](../modules/anonymous-authentication/src/test/java/dev/learn/springsecurity/anonymous/EarlyFilterTrapTest.java)

The normal demo user is `member` / `memberpass` with `ROLE_USER`. The custom guest profile creates `GuestPrincipal("guest", "Guest User")` and grants it `ROLE_ANONYMOUS`, `READ_PUBLIC_CONTENT`, and `VIEW_CATALOG`. The API/web-chain profile instead gives each chain a different string principal and authority.

### Run the default lab and observe the anonymous token

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/anonymous-authentication/pom.xml test
# 25 tests, 0 failures.

mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088'
```

In another terminal:

```bash
curl -i http://localhost:18088/public/hello
# 200, body: public
# X-Audit-Authentication: anonymous; no JSESSIONID cookie.

curl -sS http://localhost:18088/probe/context
# AnonymousAuthenticationToken, principal "anonymousUser", ROLE_ANONYMOUS.
# isAuthenticated flag is true; trust resolver says anonymous.

curl -sS http://localhost:18088/probe/java-check
# {"realAuthenticatedPrincipal":false,"tokenAuthenticatedFlag":true}

curl -i http://localhost:18088/user/home
# 302, Location: /login; request caching may set JSESSIONID for the saved URL.
```

In Spring Security 7.2.1 the token's credentials are an empty string (`credentialsNull:false`, `credentialsEmpty:true`), whereas the source PDF describes them as null. The default principal is a `String`; `/probe/unsafe-user-details-cast` deliberately casts it to `UserDetails` and fails. `/probe/mvc-authentication` shows that MVC's plain `Authentication` parameter is null for an anonymous visitor in this runtime, while `/probe/context` uses `@CurrentSecurityContext` to receive the actual anonymous token.

### Compare Java checks, SpEL, roles, and remember-me

The default chain permits `/probe/**` at the URL layer so method-security expressions can demonstrate the distinction:

```bash
curl -i http://localhost:18088/probe/method-authenticated
# 302 to /login: SpEL isAuthenticated() excludes anonymous.

curl -i http://localhost:18088/probe/method-anonymous
# 200: isAnonymous() permits the visitor.

curl -i http://localhost:18088/probe/method-fully-authenticated
# 302 to /login for an anonymous visitor.

curl -sS http://localhost:18088/probe/personalized
# Hello, Guest! Please login for personalized content.
```

The test suite supplies a `RememberMeAuthenticationToken` directly: `isAuthenticated()` and `!isAnonymous()` allow it, while `isFullyAuthenticated()` sends it to the login entry point. It also supplies a real user created by `user("member").roles("USER")`; that authentication passes `hasRole('USER')` and `isFullyAuthenticated()`. This lab's chain uses form login only, so a `curl -u` Basic header is not a way to log in. For a real endpoint needing the distinction in Java, use:

```java
Authentication auth = SecurityContextHolder.getContext().getAuthentication();
boolean realUser = auth != null
        && !new AuthenticationTrustResolverImpl().isAnonymous(auth)
        && auth.isAuthenticated();
```

Do not treat `auth.isAuthenticated()` by itself as a real-user test.

### Guest identity and guest-only authority

Stop the default app and run:

```bash
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=guest-authorities'

curl -i http://localhost:18088/catalog
# 200; anonymous guest has VIEW_CATALOG.

# This chain has form login, not Basic. Use the focused test for a real member:
mvn -f modules/anonymous-authentication/pom.xml -Dtest=GuestAuthorityProfileTest#realUserDoesNotInheritAuthoritiesGrantedOnlyToAnonymousToken test
# 403; the guest-only authority was not granted to the real member.

curl -sS http://localhost:18088/probe/context
# principal is GuestPrincipal, not String or UserDetails.
```

The `/catalog` rule uses exact `hasAuthority("VIEW_CATALOG")`; the anonymous token receives that authority through `anonymous(...).authorities(...)`. Authorities assigned to the anonymous token do not automatically become authorities of real users.

### Observe entry-point and authorization outcomes

```bash
# Default chain has form login:
curl -i http://localhost:18088/user/home
# 302 to /login.

# No form login and no Basic:
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=no-entry-point'
curl -i http://localhost:18088/user/home
# 403 from Http403ForbiddenEntryPoint.

# Explicit API-style 401:
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=custom-401'
curl -i http://localhost:18088/user/home
# 401 from HttpStatusEntryPoint; no WWW-Authenticate header.
```

`ExceptionTranslationFilter` handles `AuthenticationException` with an entry point. For an `AccessDeniedException`, it consults `AuthenticationTrustResolver`: anonymous and remember-me callers go to the entry point; fully authenticated callers go to the denied handler and receive 403. The `custom-trust-resolver` profile marks the demo `ServiceAccountAuthenticationToken` as anonymous and uses `ObjectPostProcessor` to install that resolver on `ExceptionTranslationFilter`; a service token denied `/user/home` is therefore redirected to `/login` instead of receiving 403. This is intentionally unusual.

### Other failure and architecture profiles

```bash
# Disable anonymous support; this permitted endpoint has no Authentication,
# so the deliberately unsafe getName() call throws a NullPointerException.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=anonymous-off'
curl -i http://localhost:18088/probe/unsafe-name
# 500; fix by keeping anonymous enabled or null-checking the context.

# Demonstrate a catch-all MVC exception handler intercepting method denial.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=broken-global-handler'
curl -i http://localhost:18088/probe/method-authenticated
# 500 instead of the form-login redirect; the broad MVC advice caught AccessDeniedException.

# Different anonymous settings per ordered SecurityFilterChain.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=chain-specific-guests'
curl -sS http://localhost:18088/api/guest
# principal apiGuest; authority API_GUEST.
curl -sS http://localhost:18088/web/guest
# principal webGuest; authority WEB_GUEST.

# No catch-all authorization rule: unmatched route is denied in authorizeHttpRequests.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=unmatched-rule'
curl -i http://localhost:18088/not-mentioned
# 302 to /login for anonymous; a real logged-in member gets 403.

# denyAll refuses visitors and real users.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=deny-all'
curl -i http://localhost:18088/public/hello
# 403; the rule denies everyone.

# A filter before AnonymousAuthenticationFilter sees a null context and dereferences it.
mvn -f modules/anonymous-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18088 --spring.profiles.active=unsafe-early-filter'
curl -i http://localhost:18088/public/hello
# 500; UnsafeEarlyAuthenticationFilter called getName() before a token existed.
```

The `AccessAuditFilter` is a plain class, not a `@Component`, and is inserted with `addFilterAfter(new AccessAuditFilter(), AnonymousAuthenticationFilter.class)`. This guarantees it observes the anonymous token. The test reads the built `FilterChainProxy` and asserts the actual current order. A filter placed before anonymous authentication must handle `getAuthentication() == null`; calling `.getName()` there is the PDF's deliberate NPE trap.

The `RememberMeAuthenticationToken` appears only to demonstrate the trust resolver and the `isFullyAuthenticated()` expression; the dedicated remember-me PDF covers its cookie and persistence lifecycle.

### PDF practice checks and common traps

| PDF question/trap | Correct result and lab proof |
|---|---|
| What does `AnonymousAuthenticationToken.isAuthenticated()` return? | `true`; it describes a trusted, constructed token, not proven identity. `/probe/java-check` demonstrates this. |
| Where does `AnonymousAuthenticationFilter` run? | After configured login filters and before exception translation/authorization; the filter-order test inspects the actual chain. |
| Which SpEL checks exclude anonymous? | `isAuthenticated()`, `!isAnonymous()`, and `isFullyAuthenticated()`; `hasRole('USER')` also rejects the default `ROLE_ANONYMOUS`. Plain Java `auth.isAuthenticated()` does not exclude it. |
| What is the default response without form login or Basic? | 403 via `Http403ForbiddenEntryPoint`; the `no-entry-point` profile reproduces it. |
| What happens to anonymous `@PreAuthorize("isAuthenticated()")`? | Method security denies it; without a catching MVC advice, the exception returns through the filter chain to the entry point. |
| What is the order for the lab chain? | `SecurityContextHolderFilter`, form login, anonymous filter, audit filter, `ExceptionTranslationFilter`, `AuthorizationFilter`; other authentication filters appear only when configured. |
| Can a guest pass `hasAuthority("VIEW_CATALOG")`? | Yes, if that authority is on the anonymous token; the guest profile grants it. |
| What happens when a filter before anonymous calls `.getName()`? | NPE because no earlier filter set an authentication; place the filter after anonymous or null-check. |
| Is anonymous `isAuthenticated()` different in Java and SpEL? | Yes: Java's token flag is true; SpEL's predicate is based on `!isAnonymous()`. |
| Is the anonymous token saved to a session? | No; it is made for this request, and the lab observes no `JSESSIONID`. |
| Does `permitAll()` remove the anonymous token? | No; it changes only the authorization decision. |
| What does `denyAll()` do? | Refuses anonymous and real users alike, then the entry point/denied-handler path determines the response. |
| What is the default principal type? | A string (`"anonymousUser"`), not `UserDetails`; a cast fails. A custom principal is exactly the object configured. |
| What is the difference among trust expressions? | `isAnonymous()` is anonymous only; `isAuthenticated()` includes remember-me; `isFullyAuthenticated()` excludes anonymous and remember-me; `isRememberMe()` matches remember-me. |
| Does each chain share one anonymous token configuration? | No; each matching `SecurityFilterChain` has its own anonymous filter/settings, demonstrated by `chain-specific-guests`. |
| Can an MVC `Authentication` parameter be null? | Yes for anonymous callers in this Spring MVC runtime; use the tested `@CurrentSecurityContext` form when the token is required. |
| Can catch-all `@ExceptionHandler(Exception.class)` change access behavior? | Yes; `broken-global-handler` turns method denial into 500 before `ExceptionTranslationFilter` handles it. |
| Does `@Order` on a filter place it after anonymous? | No; use `addFilterAfter`/`addFilterBefore` within `HttpSecurity`. A `Filter` bean may also be servlet-container registered. |
| Can a custom resolver change access outcome? | Yes; it changes whether a denied request is treated as anonymous/remember-me or fully authenticated. The custom-trust profile demonstrates it. |
| What does anonymous-off change? | The context authentication can be null; unsafe code throws NPE and `isAnonymous()` no longer identifies that visitor. |

### Try it yourself

1. In `AnonymousSecurityConfiguration`, remove `VIEW_CATALOG` from the guest profile and repeat `/catalog`; it should stop allowing the visitor. Add it to the real member's authorities to compare how the same exact authority check works for a logged-in user.
2. Change `/probe/java-check` to use only `authentication.isAuthenticated()`. Anonymous requests will be misclassified as real users; restore the trust-resolver check.
3. Run `unsafe-early-filter`, then add a null check or move the filter after `AnonymousAuthenticationFilter`. Compare it with the safe `AccessAuditFilter` and the filter-order test.

**Files added:** the `anonymous-authentication` module POM, nine production Java files, and thirteen test classes. The root POM now includes the module.

**Verified:** the module's 25 tests cover the anonymous token fields and non-session lifecycle, Java/SpEL differences, form-login and API entry-point outcomes, method security including remember-me, guest-only authorities, provider key validation, real filter ordering, chain-specific identities, disabled anonymous NPE, early-filter NPE, unmatched/deny-all rules, custom trust resolution, and the catch-all MVC exception trap. The full reactor passes 70 tests with no failures.
