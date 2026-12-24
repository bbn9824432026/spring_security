# Topic 3 — Form-Based Authentication

**Source PDF:** `2.Form_Based_Authentication_Simple.md.pdf`  
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, and Boot-managed Spring Security. This module continues the `SecurityFilterChain` architecture from Topic 2. Remember-me and logout have dedicated later PDFs; this lesson focuses on the form-login request, session, and handler lifecycle.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** The browser first requests `GET /login`, receives HTML and a session-bound CSRF token, then sends a form-encoded `POST /login` with cookies and fields. Before the request reaches Spring MVC, `UsernamePasswordAuthenticationFilter` checks whether the method and path match its configured login request. For a match, it reads the form fields, builds an unauthenticated `UsernamePasswordAuthenticationToken`, attaches request details, and asks the `AuthenticationManager` to authenticate it. On success, Spring applies the session-authentication strategy, stores the authenticated identity in the `SecurityContext`, saves that context through the configured repository (normally the HTTP session), and invokes a success handler. On failure it clears the context and invokes a failure handler. A separate `CsrfFilter` normally checks the submitted CSRF token before the login filter can process the POST.

2. **What was difficult before.** Applications often implemented login in a controller, checked passwords there, and manually stored user identity in a session. That duplicated credential handling and made it easy to skip password encoding, session fixation protection, CSRF checks, or consistent failure behavior.

3. **The deeper mechanism.** `UsernamePasswordAuthenticationFilter` inherits the common success/failure lifecycle from `AbstractAuthenticationProcessingFilter`; its authentication attempt is only one part of that lifecycle. The filter does not compare passwords itself: the `ProviderManager` delegates to a supporting provider such as `DaoAuthenticationProvider`, which loads a `UserDetails` and uses `PasswordEncoder.matches`. The default `SavedRequestAwareAuthenticationSuccessHandler` checks `RequestCache` first, so a user sent to login from `/profile` returns there after successful authentication unless configured to always use a fixed target. A custom `AuthenticationSuccessHandler` replaces that saved-request behavior and chooses its own destination.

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

**Module:** `modules/form-based-authentication/`. It reuses Topic 2’s `SecurityFilterChain` and authentication-provider flow, then demonstrates a custom login page, processing URL, saved-request success, generic failure, CSRF, session storage, and session fixation defense. The `broken-fields` profile intentionally configures names that do not match the form.

### APIs, types, and configuration in scope

| API / type / setting | Purpose |
|---|---|
| `UsernamePasswordAuthenticationFilter` | Intercepts the configured form-login POST and creates the username/password authentication request. |
| `AbstractAuthenticationProcessingFilter` | Provides common processing, success, and failure lifecycle for authentication filters. |
| `loginPage("/login")` | Selects the GET route that serves the form. |
| `loginProcessingUrl("/login")` | Selects the POST route consumed by the filter; no MVC POST controller is needed. |
| `usernameParameter(...)`, `passwordParameter(...)` | Set form field names; defaults are `username` and `password`. |
| `AuthenticationManager`, `ProviderManager` | Delegate authentication to configured providers. |
| `DaoAuthenticationProvider` | Loads the user and verifies the submitted password with the configured encoder. |
| `UserDetailsService`, `UserDetails` | Load stored password hash, authorities, and account-state flags. |
| `PasswordEncoder.matches(...)` | Verifies the submitted clear-text password against the stored encoding. |
| `AuthenticationSuccessHandler` | Chooses the post-login response, usually a redirect. |
| `SavedRequestAwareAuthenticationSuccessHandler` | Default behavior: redirect to the saved URL, or the default target when none exists. |
| `defaultSuccessUrl(url, alwaysUse)` | Sets a fallback destination; `true` always overrides a saved request. |
| Custom `AuthenticationSuccessHandler` | Replaces the default saved-request handler; the lab's role-based handler uses fixed local redirect paths. |
| `AuthenticationFailureHandler`, `SimpleUrlAuthenticationFailureHandler` | Handle failed authentication; common behavior is a generic redirect. |
| `failureUrl("/login?error")` | Configures the failure redirect without revealing the specific failure reason. |
| `RequestCache`, `HttpSessionRequestCache` | Save the protected request that triggered the login redirect. |
| `ExceptionTranslationFilter` | Catches downstream authentication/access exceptions and chooses an entry point or denied handler. |
| `AuthenticationEntryPoint` | Starts authentication for an anonymous request, for example by redirecting to a login page. |
| `LoginUrlAuthenticationEntryPoint` | Default form-login entry point; redirects browser requests to `/login`. |
| `HttpStatusEntryPoint` | Returns a configured HTTP status, such as 401 for a JSON API. |
| `DelegatingAuthenticationEntryPoint` | Selects an entry point by request matcher, with a fallback entry point. |
| `AccessDeniedHandler` | Handles an authenticated user who lacks authority; commonly returns 403. |
| `CsrfFilter`, `CsrfToken`, `CsrfTokenRepository` | Validate a request token and manage its storage; the HTML form must submit it. |
| `formLogin(...).permitAll()` | Makes the login page, processing URL, and failure destination publicly reachable. |
| `SessionAuthenticationStrategy` | Applies session protections after successful authentication. |
| `sessionFixation().changeSessionId()` | Rotates the session ID while keeping session data; this is the safe default. |
| `newSession()`, `migrateSession()`, `none()` | Other fixation policies; `none()` disables protection, while `newSession()` discards existing attributes. |
| `HttpSessionSecurityContextRepository` | Saves/loads the `SecurityContext` in the HTTP session. |
| `InteractiveAuthenticationSuccessEvent` | Event emitted by the interactive login filter after successful login. |
| `AuthenticationSuccessEvent` | Event emitted by the authentication manager after successful authentication; distinct from the interactive event. |
| `RememberMeServices` | Optional hook called on login success/failure when remember-me is enabled; covered in its own later module. |
| `PersistentTokenRepository`, `JdbcTokenRepositoryImpl` | Persistent remember-me token storage; also deferred to the remember-me module. |
| `InteractiveAuthenticationSuccessEvent`, `AuthenticationSuccessEvent` | Distinct events from the login filter and authentication manager. |
| Custom `UsernamePasswordAuthenticationFilter` | Advanced option for a non-form request body such as JSON; must be wired with manager, handlers, CSRF/session policy, and filter order. |
| `curl -c` / `curl -b` | Persist and resend cookies to observe the session-backed login flow. |
| `mvn -f modules/<module>/pom.xml spring-boot:run` | Runs this topic module independently. |

### Runnable code

The full source is in the workspace:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/form-based-authentication/pom.xml)
- [Security config and correct/broken profiles](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginSecurityConfiguration.java)
- [Role-based custom success handler](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/RoleBasedAuthenticationSuccessHandler.java)
- [Login form and protected pages](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginController.java)
- [Application entry point](../modules/form-based-authentication/src/main/java/dev/learn/springsecurity/formlogin/FormLoginLabApplication.java)
- [Form flow tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/FormLoginFlowTest.java)
- [Custom success-handler tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/RoleBasedSuccessHandlerTest.java)
- [Authentication entry-point tests](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/AuthenticationEntryPointTest.java)
- [Mismatched-field test](../modules/form-based-authentication/src/test/java/dev/learn/springsecurity/formlogin/BrokenFormFieldNamesTest.java)

The form submits `username`, `password`, and the rendered `_csrf` field to `POST /login`. The security filter—not a controller—handles that POST. Demo users are `learner` / `learnpass` (`ROLE_USER`) and `admin` / `adminpass` (`ROLE_ADMIN`); both are stored with a delegated password encoder and are for local learning only.

The normal profile leaves success handling to Spring Security's `SavedRequestAwareAuthenticationSuccessHandler`; `.defaultSuccessUrl("/dashboard", false)` configures its fallback without overriding a saved request. The `role-success` profile installs `RoleBasedAuthenticationSuccessHandler`: learners go to `/dashboard`, admins to `/admin/home`, and the handler deliberately ignores saved requests. Its destinations are fixed local paths rather than user-supplied redirect URLs.

The normal form-login setup also gets a `LoginUrlAuthenticationEntryPoint` from Spring Security: an anonymous browser request to a protected page is redirected to `/login`. The `json-entrypoint` profile demonstrates a `DelegatingAuthenticationEntryPoint` that returns 401 for `Accept: application/json` and falls back to the login redirect for HTML. Authenticated-but-forbidden requests still use the access-denied path and return 403.

### Run and observe

Java 25 is installed at `/usr/lib/jvm/jdk-25.0.1`; this environment’s default `java` is Java 17. Port 8080 is occupied here, so use 18085:

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/form-based-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18085'
```

In another terminal, reproduce the browser flow. The first request saves `/profile` and redirects to login; the form GET supplies the CSRF token; the successful POST returns to the saved URL:

```bash
COOKIE_JAR=$(mktemp)
trap 'rm -f "$COOKIE_JAR"' EXIT

curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" -o /dev/null \
  -w 'protected request: %{http_code}, redirect=%{redirect_url}\n' \
  http://localhost:18085/profile
# 302, redirect=http://localhost:18085/login

PAGE=$(curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" http://localhost:18085/login)
TOKEN=$(printf '%s' "$PAGE" | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p')
test -n "$TOKEN" && echo 'CSRF token rendered'

curl -sS -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
  --data-urlencode 'username=learner' \
  --data-urlencode 'password=learnpass' \
  --data-urlencode "_csrf=$TOKEN" \
  -o /dev/null -w 'login POST: %{http_code}, redirect=%{redirect_url}\n' \
  http://localhost:18085/login
# 302, redirect=http://localhost:18085/profile?continue

curl -sS -b "$COOKIE_JAR" http://localhost:18085/profile
# profile for learner
```

The live run also confirms that the session ID changes at successful login. A POST without `_csrf` returns **403** before the login filter; a wrong password with a valid token redirects to `/login?error`. The login page displays the same generic message for authentication failures.

The default handler's two paths are tested: a direct login with no saved request goes to `/dashboard`, while a login after requesting `/profile` goes back to `/profile?continue`. Under `role-success`, both users instead go to the handler's role-based fixed destination.

To compare authentication entry points, run the JSON profile:

```bash
mvn -f modules/form-based-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18086 --spring.profiles.active=json-entrypoint'

curl -i -H 'Accept: application/json' http://localhost:18086/profile
# 401 — HttpStatusEntryPoint selected for JSON

curl -i -H 'Accept: text/html' http://localhost:18086/profile
# 302, Location: /login — LoginUrlAuthenticationEntryPoint fallback
```

To observe the custom success handler, run with `--spring.profiles.active=role-success` and post the same CSRF-protected form: `learner` is redirected to `/dashboard`, while `admin` is redirected to `/admin/home`. The handler replaces the default saved-request-aware handler.

To reproduce the field-name bug, stop the app and start the `broken-fields` profile:

```bash
mvn -f modules/form-based-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18085 --spring.profiles.active=broken-fields'
```

The page still sends `username` and `password`, while that profile configures the filter to read `email` and `passwd`. Submitting the visible form therefore redirects to `/login?error`.

### Try it yourself

1. Change the normal profile to `usernameParameter("email")` and `passwordParameter("passwd")` without changing the HTML field names. Re-submit and observe the generic failure redirect.
2. Change `defaultSuccessUrl("/dashboard", false)` to `defaultSuccessUrl("/dashboard", true)`. After visiting `/profile` first, login now goes to `/dashboard` rather than the saved page; then run the `role-success` profile to see a custom handler replace that behavior.
3. Run the `json-entrypoint` profile and compare `Accept: application/json` with `Accept: text/html`: the first gets 401, the second is redirected to login. Remove the hidden CSRF input separately and confirm the POST gets 403 before username/password authentication runs.

**Files added:** the `form-based-authentication` module POM, four production Java classes, and four test classes. The root POM now includes the module.

**Verified:** module tests cover rendered CSRF field, successful and failed login, default and custom success handlers, browser and JSON authentication entry points, saved-request redirect, session context storage, missing CSRF, and mismatched field names. A live run confirmed the redirect flow and session ID rotation.
