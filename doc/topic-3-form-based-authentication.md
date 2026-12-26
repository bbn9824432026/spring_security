# Topic 3 — Form-Based Authentication

**Source PDF:** `2.Form_Based_Authentication_Simple.md.pdf`
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, and Boot-managed Spring Security. This module continues the `SecurityFilterChain` architecture from Topic 2. Remember-me and logout have dedicated later PDFs; this lesson focuses on the form-login request, session, and handler lifecycle.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** The browser first requests `GET /login`, receives HTML and a session-bound CSRF token, then sends a form-encoded `POST /login` with cookies and fields. Before the request reaches Spring MVC, `UsernamePasswordAuthenticationFilter` checks whether the method and path match its configured login request. For a match, it reads the form fields, builds an unauthenticated `UsernamePasswordAuthenticationToken`, attaches request details, and asks the `AuthenticationManager` to authenticate it. On success, Spring applies the session-authentication strategy, stores the authenticated identity in the `SecurityContext`, saves that context through the configured repository (normally the HTTP session), and invokes a success handler. On failure it clears the context and invokes a failure handler. A separate `CsrfFilter` normally checks the submitted CSRF token before the login filter can process the POST.

2. **What was difficult before.** Applications often implemented login in a controller, checked passwords there, and manually stored user identity in a session. That duplicated credential handling and made it easy to skip password encoding, session fixation protection, CSRF checks, or consistent failure behavior.

3. **The deeper mechanism.** `UsernamePasswordAuthenticationFilter` inherits the common success/failure lifecycle from `AbstractAuthenticationProcessingFilter`; its authentication attempt is only one part of that lifecycle. The filter does not compare passwords itself: the `ProviderManager` delegates to a supporting provider such as `DaoAuthenticationProvider`, which loads a `UserDetails` and uses `PasswordEncoder.matches`. The default `SavedRequestAwareAuthenticationSuccessHandler` checks `RequestCache` first, so a user sent to login from `/profile` returns there after successful authentication unless configured to always use a fixed target. A custom `AuthenticationSuccessHandler` replaces that saved-request behavior unless it explicitly delegates to or extends the saved-request-aware handler.

   For an anonymous request to a protected page, `ExceptionTranslationFilter` calls an `AuthenticationEntryPoint`. Form login supplies a `LoginUrlAuthenticationEntryPoint` that redirects to `/login`. A JSON API can instead use `HttpStatusEntryPoint(UNAUTHORIZED)`; a `DelegatingAuthenticationEntryPoint` can choose between them from the request headers. An authenticated user who lacks authority is not sent to an entry point: the access-denied path invokes an `AccessDeniedHandler` and typically returns 403.

4. **How the concept works.** The filter owns the login POST, while a controller owns the login-page GET. This keeps credential verification and the transition from anonymous to authenticated state inside Spring Security’s ordered filter pipeline.

5. **The traps.**
   - A custom login page must be publicly reachable, and its field names must match `usernameParameter` and `passwordParameter`.
   - A form POST without a valid CSRF token is rejected before authentication; that is not a bad-password failure.
   - Form-login failure normally redirects to `/login?error` (302), not 401. A generic message avoids revealing whether a username exists.
   - The default success handler is `SavedRequestAwareAuthenticationSuccessHandler`: it honors a saved request, then falls back to the configured default target. `defaultSuccessUrl("/dashboard", true)` always overrides the saved request.
   - `AuthenticationEntryPoint` is for an unauthenticated caller who needs to authenticate; `AccessDeniedHandler` is for an authenticated caller who lacks access. Mixing these up commonly causes incorrect 401/403 or redirect behavior.
   - Session fixation protection changes the session ID after authentication. Disabling it is unsafe; changing to a brand-new session can discard session data.
   - `SessionCreationPolicy.STATELESS` is usually incompatible with browser form login because the next request has no saved security context.

6. **How to observe it.** The lab’s login page renders the actual CSRF token. With `curl -c/-b`, inspect the redirect, session cookie, and post-login destination. A protected request first redirects to `/login`; a successful POST returns to the saved request and rotates the session ID. Tests distinguish a missing CSRF token (403) from a bad password (302 to `/login?error`).

## Part B — Hands-on lab

**Module:** `modules/form-based-authentication/`. This lab intentionally does **not** call `http.formLogin(...)`. It creates one `UsernamePasswordAuthenticationFilter`, one `ProviderManager`, and one `DaoAuthenticationProvider`, then explicitly gives the filter its collaborators and places it in one `SecurityFilterChain`. `HttpSecurity` still assembles the supporting context, CSRF, exception, authorization, anonymous, and logout filters; those framework-managed filters are configured explicitly through their DSLs so the lab does not accidentally build an incomplete or duplicated chain.

### APIs, types, and configuration in scope

| API / type / setting | Purpose |
|---|---|
| `UsernamePasswordAuthenticationFilter` | Parses the form POST and creates an unauthenticated username/password token. |
| `PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/login")` | Ensures only the login POST is intercepted; GET `/login` remains an MVC request. |
| `AbstractAuthenticationProcessingFilter` | Base lifecycle: match request → attempt authentication → session strategy → context save → success/failure handler. |
| `UsernamePasswordAuthenticationToken.unauthenticated(...)` | Request token carrying username/password with no authorities and `isAuthenticated() == false`. |
| `AuthenticationDetailsSource`, `WebAuthenticationDetailsSource` | Adds servlet request details such as remote address and session ID to the token. |
| `AuthenticationManager`, `ProviderManager` | Routes authentication tokens to supporting providers. |
| `AuthenticationProvider.supports(...)` | Lets the manager choose which provider can handle the token class. |
| `DaoAuthenticationProvider` | Loads local `UserDetails`, checks account state, and verifies the submitted password. |
| `UserDetailsService`, `InMemoryUserDetailsManager` | Demo lookup supplying the encoded password hash and authorities. |
| `PasswordEncoder`, `DelegatingPasswordEncoder` | Stores and verifies password hashes using an encoded value with an algorithm identifier. |
| `ProviderManager.setEraseCredentialsAfterAuthentication(true)` | Erases password credentials from the authenticated token after success. |
| `DefaultAuthenticationEventPublisher` | Publishes manager-level authentication success/failure events. |
| `ApplicationEventPublisher` | Also wires the interactive filter event publisher when the filter succeeds. |
| `AuthenticationSuccessHandler` | Controls the response after successful authentication. |
| `SavedRequestAwareAuthenticationSuccessHandler` | Honors the saved destination first; otherwise uses its default target behavior. |
| `RoleBasedAuthenticationSuccessHandler` | Extends the saved-request handler and chooses a fixed role-based fallback only if no request was saved. |
| `AuthenticationFailureHandler`, `SimpleUrlAuthenticationFailureHandler` | Clears/records the failure and redirects to the same generic `/login?error` destination. |
| `SecurityContextRepository` | Loads/saves authentication state across the request boundary. |
| `DelegatingSecurityContextRepository` | Delegates to both request-attribute and HTTP-session repositories. |
| `RequestAttributeSecurityContextRepository` | Keeps the security context available through request dispatches. |
| `HttpSessionSecurityContextRepository` | Persists the authenticated context between browser requests. |
| `SecurityContextHolderFilter` | Loads a deferred context before authentication and clears thread state after the request. |
| `SessionAuthenticationStrategy` | Runs after authentication succeeds and before the filter saves the authenticated context. |
| `CompositeSessionAuthenticationStrategy` | Runs the configured session fixation and CSRF-session strategies in order. |
| `ChangeSessionIdAuthenticationStrategy` | Changes the session ID during login while retaining session attributes. |
| `CsrfAuthenticationStrategy` | Removes the pre-login CSRF token after authentication so the next request obtains a fresh token. |
| `CsrfFilter`, `CsrfTokenRepository`, `HttpSessionCsrfTokenRepository` | Enforce CSRF validation and store the token in the session. |
| `RequestCache`, `HttpSessionRequestCache` | Stores the protected request to revisit after login. |
| `ExceptionTranslationFilter` | Converts downstream authentication/access denial exceptions into entry-point/denied-handler calls. |
| `AuthenticationEntryPoint`, `LoginUrlAuthenticationEntryPoint` | Starts browser authentication by redirecting unauthenticated requests to `/login`. |
| `DelegatingAuthenticationEntryPoint` | Selects a 401 entry point for JSON and a login redirect fallback for browser requests. |
| `MediaTypeRequestMatcher` | Matches JSON `Accept` requests; the lab ignores `*/*` so no Accept header falls back to browser behavior. |
| `HttpStatusEntryPoint` | Returns HTTP 401 without a redirect for JSON callers. |
| `AccessDeniedHandler`, `AccessDeniedHandlerImpl` | Handles authenticated callers lacking authority with HTTP 403. |
| `SecurityFilterChain` | Holds the ordered filters and request authorization for this single chain. |
| `HttpSecurity.addFilterAt(...)` | Places the explicit username/password filter at Spring Security's known form-login filter slot. |
| `http.authenticationManager(...)` | Makes the same explicitly built manager available to the rest of the chain. |
| `logout(...)` | Adds Spring's logout filter; its POST remains CSRF-protected. |
| `InteractiveAuthenticationSuccessEvent` | Filter-level event emitted after interactive login success. |
| `AuthenticationSuccessEvent` / `AbstractAuthenticationFailureEvent` | Manager-level events published by the configured event publisher. |
| `RememberMeServices` | Optional hook for remember-me lifecycle; intentionally not enabled in this module. |
| `mvn -f modules/form-based-authentication/pom.xml spring-boot:run` | Runs this module independently. |
| `curl -c` / `curl -b` | Saves and resends cookies to observe saved requests and session-backed context. |

### Runnable implementation and flow

The full source is in the workspace:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/form-based-authentication/pom.xml)
- [Explicit filter, manager, provider, repositories, strategies, and the single chain](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginSecurityConfiguration.java)
- [Saved-request-aware, role-based fallback handler](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/RoleBasedAuthenticationSuccessHandler.java)
- [Login form and protected pages](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginController.java)
- [Application entry point](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginLabApplication.java)
- [Form, CSRF, session, and saved-request tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/FormLoginFlowTest.java)
- [Role-based success fallback tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/RoleBasedSuccessHandlerTest.java)
- [Browser-vs-JSON entry-point tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/AuthenticationEntryPointTest.java)
- [Explicit one-chain/filter/provider inspection tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/ExplicitFormAuthenticationWiringTest.java)
- [Mismatched parameter-name contrast](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/BrokenFormFieldNamesTest.java)

The form submits `username`, `password`, and the rendered `_csrf` field to `POST /login`. There is no MVC POST handler. The single explicit filter matches only `POST /login`, creates an unauthenticated token, and delegates to the manager:

```text
SecurityContextHolderFilter
  -> CsrfFilter                  rejects invalid/missing token before login
  -> UsernamePasswordAuthenticationFilter (explicit instance)
       -> ProviderManager
            -> DaoAuthenticationProvider
                 -> UserDetailsService.loadUserByUsername
                 -> PasswordEncoder.matches(rawPassword, storedHash)
       -> SessionAuthenticationStrategy
       -> SecurityContextRepository.saveContext(...)
       -> AuthenticationSuccessHandler or AuthenticationFailureHandler
  -> AnonymousAuthenticationFilter (only if login did not establish identity)
  -> ExceptionTranslationFilter
  -> AuthorizationFilter
  -> DispatcherServlet/controller
```

In the configuration, `ProviderManager` is constructed with exactly one `DaoAuthenticationProvider`; the manager checks `supports(UsernamePasswordAuthenticationToken.class)`, then delegates. The provider calls `UserDetailsService.loadUserByUsername(username)`; it then checks account state (enabled, unlocked, and not expired), calls `PasswordEncoder.matches(submittedPassword, storedHash)`, checks that the password itself is not expired, and creates the authenticated token with the user's authorities. The filter never compares passwords. A missing username is hidden as `BadCredentialsException`; wrong passwords also produce `BadCredentialsException`. Disabled, locked, account-expired, and credentials-expired users produce `DisabledException`, `LockedException`, `AccountExpiredException`, and `CredentialsExpiredException`, respectively. These are all `AuthenticationException`s, so the filter clears the failed context and the configured failure handler returns the same generic redirect. On success, the session strategy runs, then the filter saves the authenticated `SecurityContext` to the same repository configured for the chain. Credentials are erased by the manager after successful authentication.

The filter is created inside the `SecurityFilterChain` method rather than as a servlet `Filter` bean, so Boot cannot register a second copy outside Spring Security. `setRequiresAuthenticationRequestMatcher(POST /login)` is explicit: `setFilterProcessesUrl("/login")` alone can make a manually created filter match GET and POST, which would steal the MVC login-page request. The module has exactly one chain; the test inspects that chain and verifies context → CSRF → form filter → anonymous order.

The `RoleBasedAuthenticationSuccessHandler` extends `SavedRequestAwareAuthenticationSuccessHandler`. The superclass first checks `RequestCache`; only when there is no saved request does the override select `/dashboard` for a learner or `/admin/home` for an administrator. This gives one handler and one chain while showing how to extend framework behavior without replacing its saved-request responsibility. The explicit `DelegatingAuthenticationEntryPoint` sends JSON callers to 401 and uses `LoginUrlAuthenticationEntryPoint` for browser requests. An authenticated user without `ROLE_ADMIN` instead goes to `AccessDeniedHandlerImpl` and receives 403.

### Run and observe

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"
mvn -f modules/form-based-authentication/pom.xml test
mvn -f modules/form-based-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18085'
```

In another terminal, reproduce the browser session:

```bash
COOKIE_JAR=$(mktemp)
trap 'rm -f "$COOKIE_JAR"' EXIT

curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" -o /dev/null \
  -w 'protected request: %{http_code}, redirect=%{redirect_url}\n' \
  http://localhost:18085/profile
# 302 -> /login; RequestCache stores /profile

PAGE=$(curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" http://localhost:18085/login)
TOKEN=$(printf '%s' "$PAGE" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p')
test -n "$TOKEN" && echo 'CSRF token rendered'

curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
  --data-urlencode 'username=learner' \
  --data-urlencode 'password=learnpass' \
  --data-urlencode "_csrf=$TOKEN" \
  -o /dev/null -w 'login POST: %{http_code}, redirect=%{redirect_url}\n' \
  http://localhost:18085/login
# 302 -> saved /profile?continue, before the role-based fallback is considered

curl -sS -b "$COOKIE_JAR" http://localhost:18085/profile
# profile for learner
```

Observe the distinctions:

| Request | Expected response | Component responsible |
|---|---|---|
| `GET /login` | 200 and HTML containing `_csrf`, `username`, `password` | MVC controller; the form filter matches POST only. |
| `GET /profile` without login | 302 to `/login` | `ExceptionTranslationFilter` invokes browser `LoginUrlAuthenticationEntryPoint`; `RequestCache` saves the original URL. |
| `POST /login` without CSRF | 403 | `CsrfFilter` rejects it before the authentication filter runs. |
| `POST /login` with wrong password and valid CSRF | 302 to `/login?error` | Provider failure is passed to the generic `AuthenticationFailureHandler`. |
| Successful login without saved request as learner/admin | 302 to `/dashboard` or `/admin/home` | Role-based fallback in the success handler. |
| Successful login after requesting `/profile` | Redirect to saved `/profile?continue` | `SavedRequestAwareAuthenticationSuccessHandler` takes precedence over that fallback. |
| `GET /profile` with `Accept: application/json` | 401 | `DelegatingAuthenticationEntryPoint` chooses `HttpStatusEntryPoint`. |
| Same route with `Accept: text/html` or no Accept header | 302 to `/login` | Delegating entry point fallback. |
| `GET /admin/home` authenticated as learner | 403 | `AccessDeniedHandlerImpl`, because the user is authenticated but lacks `ROLE_ADMIN`. |

Demo credentials are `learner` / `learnpass` (`ROLE_USER`) and `admin` / `adminpass` (`ROLE_ADMIN`). They are local teaching credentials only.

### Deliberately contrasting filter parameters

The filter reads the exact names supplied by `setUsernameParameter` and `setPasswordParameter`. The test constructs a filter configured for `email` / `passwd`, submits `username` / `password`, and captures the token handed to its manager: both submitted values are empty strings. The mismatch is not magical validation; it is a parameter lookup miss followed by the filter's documented empty-string fallback. Align the HTML names, or configure the filter names to match them.

### Try it yourself

1. Change the filter matcher from `POST /login` to all methods at `/login`. Request the form page and observe the login filter intercepting GET instead of letting the controller render it.
2. Change `setUsernameParameter("username")` to `"email"` without changing the HTML. Inspect the token sent to the manager and watch the generic failure redirect.
3. Remove the hidden CSRF input, then retry with a wrong password but a valid token. The first request stops at `CsrfFilter` with 403; the second reaches the provider and redirects to `/login?error`.
4. Change the entry-point matcher or remove `MediaType.ALL` from its ignored media types. Compare requests with no `Accept`, `text/html`, and `application/json`.

**Change:** Replaced the profile-selected `formLogin(...)` DSL setup with one explicitly wired `UsernamePasswordAuthenticationFilter`, `ProviderManager`, and `DaoAuthenticationProvider`; explicitly configured context/CSRF/request-cache/session/entry/failure/success/denied collaborators; converted the role handler into a saved-request-aware extension; replaced profile-driven tests with single-chain wiring assertions and behavior tests.

**Verified:** the module tests exercise the chain count and filter order, provider selection, CSRF rejection, success/failure flows, saved request, role-based fallback, JSON/browser entry points, session context storage, and mismatched form field names.
