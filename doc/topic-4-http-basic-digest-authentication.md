# Topic 4 — HTTP Basic and Digest Authentication

**Source PDF:** `3. HTTP_Basic_Digest_Authentication_Simple.md.pdf`  
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, Spring Security 7.2.1 as managed by Boot. This module is independently runnable and continues the `SecurityFilterChain`, authentication-provider, and exception-translation ideas from Topics 2–3. Digest is explained but intentionally not enabled: it is a legacy protocol and modern password storage is incompatible with its server-side verification requirements.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** HTTP Basic (specified by RFC 7617) puts `username:password` into bytes, Base64-encodes those bytes, and places the result in the `Authorization` header of an HTTP request. Base64 is reversible encoding, not encryption. A TLS connection encrypts the request bytes while they cross the network; without TLS, anyone able to observe the connection can decode the credentials. In Spring Security, `BasicAuthenticationFilter` examines requests in the servlet filter chain. When it sees a Basic header, it decodes the bytes, splits at the first colon, creates an unauthenticated username/password token, and passes that token to the `AuthenticationManager`. On success, the filter places the authenticated result into the request thread's `SecurityContext`; a configured `SecurityContextRepository` can save it into an HTTP session. In stateless mode, the context exists for the current request and is discarded at its end.

2. **What was difficult before.** Requiring every API controller to parse headers, decode credentials, compare passwords, and hand-roll 401/403 responses meant every endpoint could implement a subtly different protocol. Common consequences were accidentally comparing plaintext passwords, returning 500 for malformed headers, or confusing "not authenticated" with "authenticated but forbidden." Basic authentication standardizes the credential format and lets the Spring Security filter chain own those decisions.

3. **The deeper mechanism.** `BasicAuthenticationFilter` extends `OncePerRequestFilter`, not form login's `AbstractAuthenticationProcessingFilter`: it has no login URL and can inspect every request bearing the header. It splits the decoded credential at the first colon, so a colon can be part of the password; malformed Base64 or a decoded value without a colon becomes a bad-credentials failure. The filter delegates password verification to an `AuthenticationManager` (normally a `ProviderManager` using a `DaoAuthenticationProvider`), which loads `UserDetails` and calls `PasswordEncoder.matches`. A successful `ProviderManager` normally erases credentials on the returned `Authentication`; if a custom `UserDetailsService` returns the exact same mutable `UserDetails` object from a cache on every call, that erasure can null its stored password and make later logins fail. The lab returns a fresh `UserDetails` copy for each lookup.

   On success, the filter saves the context through the `SecurityContextRepository` if the selected session policy allows it; a servlet session stores it under `SPRING_SECURITY_CONTEXT`. Stateless configurations use a non-persisting repository (`NullSecurityContextRepository`), so the current thread's context is cleared at request completion. On authentication failure, the Basic filter clears the holder's context and invokes an `AuthenticationEntryPoint`; the standard `BasicAuthenticationEntryPoint` sends 401 and `WWW-Authenticate: Basic realm="..."`. A realm is a client-facing label, not a security boundary. Missing credentials reach the entry point through `ExceptionTranslationFilter`; malformed or rejected Basic credentials reach it through the Basic filter. An authenticated user who lacks authority instead reaches an `AccessDeniedHandler` and gets 403. The entry point belongs in both `httpBasic(...)` and `exceptionHandling(...)` when both failure paths must return the same response.

4. **How the concept works.** Basic removes the need for a login page, not the need to authenticate each request. With `SessionCreationPolicy.STATELESS`, every request must carry credentials and incurs a credential lookup and password check; with an HTTP session, a successful authentication can be restored from the session on later requests. Separate ordered filter chains can give `/api/**` stateless Basic/JSON behavior while the browser UI keeps form login and a session.

5. **The traps.**
   - Base64 is trivially decoded; Basic credentials require HTTPS in production.
   - Stateless Basic plus BCrypt repeats the intentionally expensive password verification for every request. Measure the cost before changing the encoder; reducing BCrypt strength trades away password-guessing resistance. A token protocol can avoid repeating the password check, but introduces token issuance, expiry, revocation, key rotation, and validation concerns.
   - A 401 means authentication is needed or failed; 403 means the caller is authenticated but lacks permission. `AnonymousAuthenticationFilter` can place an `AnonymousAuthenticationToken` in the context, so a non-null `Authentication` alone does not mean a real login.
   - A session-backed Basic login can make the session win over a Basic header for the same username: the filter skips re-authentication in that case. Do not treat a changed password in the header as a reliable way to switch identities inside that session. `RememberMeAuthenticationFilter` runs later in the chain, so it is not what causes Basic's same-user skip.
   - `OncePerRequestFilter` uses a request attribute whose name ends in `.FILTERED` to avoid nested re-entry on the same request. It does not mean "this filter will only ever run once for the lifetime of a request object"; the marker is removed after the current invocation unwinds.
   - The PDF's shortcut that "no session cookie means CSRF is impossible" needs qualification. Browser-cached Basic credentials can also be sent automatically by a browser. Disable CSRF only when the API's actual clients supply credentials explicitly and the endpoint design does not rely on ambient browser credentials; statelessness by itself is not a CSRF proof.
   - Digest sends a password-derived response instead of the password, but its MD5-based construction is obsolete. Its server-issued nonce should limit response reuse, but weak nonce handling can still permit replay. The server needs a recoverable password or the realm-specific `MD5(username:realm:password)` value; a BCrypt hash cannot be reversed to calculate that value. Do not introduce Digest for a new application.
   - If a 401 lacks `WWW-Authenticate`, browsers will not show the built-in Basic login popup. That omission can be intentional for a JavaScript/JSON client.

6. **How to observe it.** Run the default lab and use `curl -i -u api-reader:read-secret ...`: inspect the 200 JSON response and absence of `JSESSIONID`. Send no credentials or a wrong password and inspect the JSON 401. Use the `basic-challenge` profile to compare the 401 challenge header. The `stateful-basic` profile demonstrates the cookie-backed context; the tests count `UserDetailsService` calls and prove stateless requests repeat lookup while a session request does not. Enable `logging.level.dev.learn.springsecurity.httpbasic.ApiClientUserDetailsService=DEBUG` to see lookup counts without logging credentials.

## Part B — Hands-on lab

**Module:** `modules/http-basic-digest-authentication/`. It contains a stateless JSON API as the default profile, plus comparison profiles for a Basic challenge, stateful Basic, Boot's default security, mixed form+Basic entry-point selection, and separate API/web chains. The Digest part is a protocol analysis rather than an enabled server configuration because the PDF itself labels Digest legacy and its password-storage requirement conflicts with modern adaptive password hashing.

### APIs, types, settings, and commands in scope

| API / type / setting | Purpose |
|---|---|
| `Authorization: Basic <base64>` | Carries Base64 of the literal `username:password`; it is not encrypted. |
| `WWW-Authenticate: Basic realm="..."` | Challenges an HTTP client and may trigger a browser's native login popup. |
| `BasicAuthenticationFilter` | Reads Basic headers on requests and delegates credential verification; it extends `OncePerRequestFilter`. |
| `OncePerRequestFilter` | Uses a per-request marker to avoid nested execution while a filter invocation is already active. |
| `UsernamePasswordAuthenticationToken.unauthenticated(...)` | Represents credentials that still need authentication. |
| `AuthenticationManager`, `ProviderManager` | Route an authentication token to a supporting provider and erase credentials after success by default. |
| `DaoAuthenticationProvider` | Loads a `UserDetails` and verifies its password through `PasswordEncoder`. |
| `UserDetailsService.loadUserByUsername(...)` | Loads a human user or API client; Basic's username can be a client ID. |
| `UserDetails`, `User.builder()` | Supply an encoded secret, authorities, and account/credential state to the provider. |
| `PasswordEncoderFactories.createDelegatingPasswordEncoder()` | Creates the password encoder; `{bcrypt}` is the default encoded format in this lab. |
| `PasswordEncoder.matches(...)` | Checks submitted credentials against the stored encoded password. |
| `accountExpired(...)`, `credentialsExpired(...)` | Mark inactive clients or expired secrets so the provider rejects authentication. |
| `SessionCreationPolicy.IF_REQUIRED` | Allows a successful Basic authentication to be saved in an HTTP session. |
| `SessionCreationPolicy.STATELESS` | Does not use an HTTP session for the security context; credentials are checked per request. |
| `SecurityContextHolderFilter` | Obtains the request security context from its configured repository and clears thread state at request completion. |
| `HttpSessionSecurityContextRepository` | Stores/loads the `SecurityContext` through an HTTP session. |
| `NullSecurityContextRepository` | Does not persist the security context across requests. |
| `SPRING_SECURITY_CONTEXT` | The usual session attribute name that stores the saved `SecurityContext`. |
| `SecurityContextHolder` | Holds the current request's `Authentication`, normally via thread-local storage. |
| `AnonymousAuthenticationFilter`, `AnonymousAuthenticationToken` | Supply/identify anonymous authentication; `ExceptionTranslationFilter` distinguishes that token from a real authenticated principal. |
| `RememberMeAuthenticationFilter` | Runs after Basic in the filter chain; it does not set an authentication before Basic's same-user check. |
| `BasicAuthenticationEntryPoint` | Returns 401 with `WWW-Authenticate` and a configured realm. |
| `AuthenticationEntryPoint` | Starts authentication for an unauthenticated request or rejected credentials. |
| `ExceptionTranslationFilter` | Converts downstream authentication/access exceptions into an entry-point or denied-handler response. |
| `AccessDeniedHandler` | Handles authenticated callers who lack authorization; the lab returns JSON 403. |
| `httpBasic(basic -> ...)` | Adds HTTP Basic and configures its challenge/credential-failure entry point. |
| `exceptionHandling(...)` | Configures the entry point for missing credentials and the handler for access denial. |
| `realmName(...)` | Sets the Basic challenge label; the realm does not protect resources by itself. |
| `SecurityFilterChain.securityMatcher(...)`, `@Order` | Selects ordered chains for separate API and browser URL spaces. |
| `formLogin(...)` | Configures the browser form-login mechanism and its login redirect. |
| `Customizer.withDefaults()` | Enables the default Basic/form-login behavior without supplying a customizer. |
| `authorizeHttpRequests(...)`, `requestMatchers(...)`, `permitAll()`, `hasRole(...)`, `anyRequest().authenticated()` | Configure route authorization; the lab exposes a public ping and protects data/admin routes. |
| `HttpSecurity.build()` | Builds the configured `SecurityFilterChain`. |
| `@Configuration`, `@Bean`, `@Order` | Declare security configuration beans and establish chain precedence. |
| `@EnableWebSecurity` | Explicitly enables Spring Security web integration in non-Boot setups; this Boot lab gets it from auto-configuration. |
| `ApiClientRepository` | Repository abstraction a production `UserDetailsService` can inject; the lab uses an in-memory client map instead of introducing a database. |
| `UsernameNotFoundException`, `SimpleGrantedAuthority` | Represent a missing client and explicit authorities in a repository-backed `UserDetailsService`. |
| `AbstractHttpConfigurer::disable` for CSRF | Disables CSRF; use only with an explicit client/authentication model that makes it appropriate. |
| `DigestAuthenticationFilter` | Legacy Spring filter for HTTP Digest; present in the resolved Spring Security 7.2.1 jar, but not enabled in this lab. |
| `SpringBootWebSecurityConfiguration` | Boot web-security auto-configuration that contributes the default filter chain when the application has not supplied one. |
| `UserDetailsServiceAutoConfiguration` | Boot auto-configuration that creates the development `user` account and logs its generated password when no user service is configured. |
| `BasicAuthenticationEntryPoint.setRealmName(...)` | Sets the realm on the standard Basic entry point used in the challenge profile. |
| `ObjectMapper.writeValue(...)` | Serializes the lab's fixed JSON 401/403 response bodies (Boot 4 uses Jackson 3's `tools.jackson` package). |
| `curl -u user:password` | Sends an explicit Basic `Authorization` header for local demonstrations. |
| `curl -i`, `-c`, and `-b` | Show headers and persist/resend cookies when comparing stateful and stateless profiles. |
| `mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run` | Runs this module independently of the reactor. |

### Form login compared with HTTP Basic

| Behavior | Form login | HTTP Basic |
|---|---|---|
| Filter base | `AbstractAuthenticationProcessingFilter` | `OncePerRequestFilter` |
| Trigger | Matching form POST URL, usually `/login` | Each request with an `Authorization: Basic` header |
| Credential form | Form fields | Base64 of `username:password` in a header |
| Successful response | Usually redirects to the saved/default page | Request continues to the protected endpoint |
| Failed authentication | Usually redirects to the login page | 401; standard entry point adds `WWW-Authenticate` |
| Session usage | Usually session-backed | Optional; stateless APIs should explicitly select `STATELESS` |
| Browser experience | HTML login form | Native browser popup only when challenge header is present |
| CSRF | Keep protection for browser forms | Depends on whether credentials are ambient/browser-managed; stateless alone does not remove that risk |

### Runnable code and source map

The complete source is in the workspace:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/http-basic-digest-authentication/pom.xml)
- [Security chains and profiles](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/BasicSecurityConfiguration.java)
- [Application entry point](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/HttpBasicLabApplication.java)
- [API client `UserDetailsService`](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/ApiClientUserDetailsService.java)
- [JSON 401 entry point](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/JsonAuthenticationEntryPoint.java)
- [JSON 403 handler](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/JsonAccessDeniedHandler.java)
- [Error response record](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/ApiErrorResponse.java)
- [Demo endpoints](../modules/http-basic-digest-authentication/src/main/java/dev/learn/springsecurity/httpbasic/BasicLabController.java)
- [Stateless request, malformed-header, 401/403 and account-state tests](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/StatelessBasicAuthenticationTest.java)
- [Basic challenge and realm tests](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/BasicChallengeProfileTest.java)
- [Stateful session and same-username behavior tests](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/StatefulBasicProfileTest.java)
- [Mixed Basic/form entry-point tests](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/MixedLoginProfileTest.java)
- [Separate API/web chain tests](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/SeparateChainsProfileTest.java)
- [Boot default security test](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/BootDefaultAutoConfigurationTest.java)
- [Nested `OncePerRequestFilter` mechanics test](../modules/http-basic-digest-authentication/src/test/java/dev/learn/springsecurity/httpbasic/OncePerRequestFilterMechanicsTest.java)

Run the module's focused tests with:

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml test
# 17 tests, 0 failures.
```

The in-memory custom `UserDetailsService` represents a client repository without adding a database to this authentication-focused lab. `api-reader` has `API_READ`; `api-admin` has `API_READ` and `ROLE_API_ADMIN`. `inactive-client` and `expired-secret` demonstrate account-state rejection. Demo credentials are local-only examples: `api-reader` / `read-secret` and `api-admin` / `admin-secret`.

The stateless JSON profile sets the same JSON entry point in both `httpBasic(...)` and `exceptionHandling(...)`. The first handles invalid Basic credentials; the second handles a request with no credentials. Its 401 intentionally has no `WWW-Authenticate`, so it will not trigger a native browser popup. The `basic-challenge` profile uses `BasicAuthenticationEntryPoint` for both paths and exposes the realm challenge instead. Both profiles use a fixed error message, not `authException.getMessage()`, to avoid null handling bugs and leaking authentication details.

`ApiClientUserDetailsService` stores immutable client records and creates a fresh `UserDetails` for every lookup. `ProviderManager` erases credentials from the authenticated result by default. Returning one cached mutable `UserDetails` instance directly would erase its encoded password on the first successful login and break later requests; the repeated-request test catches that failure.

### Run the default stateless API

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/http-basic-digest-authentication/pom.xml test
# All topic-module tests should pass.

mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087'
```

In another terminal:

```bash
curl -i http://localhost:18087/api/data
# 401; JSON body says "Authentication required"; no WWW-Authenticate header in this profile.

curl -i -u api-reader:read-secret http://localhost:18087/api/data
# 200; JSON identity for api-reader; no JSESSIONID cookie.

curl -i -u api-reader:wrong-secret http://localhost:18087/api/data
# 401; same generic JSON message, without password/provider details.

curl -i -u api-reader:read-secret http://localhost:18087/api/admin/report
# 403; credentials were accepted, but API_READ is not ROLE_API_ADMIN.

curl -i -u api-admin:admin-secret http://localhost:18087/api/admin/report
# 200; api-admin has ROLE_API_ADMIN.

curl -i http://localhost:18087/api/public/ping
# 200; {"message":"pong"} with no credentials.
```

The exact `timestamp` in error JSON varies. A successful response includes the principal and authorities; Spring Security may add `FACTOR_PASSWORD` as a granted authority in addition to the configured permissions. The 401/403 status distinction and absence of a session cookie are stable assertions in the tests.

To see why Basic is not encrypted, Base64-decode the credential payload locally:

```bash
printf 'bob:pass123' | base64
# Ym9iOnBhc3MxMjM=

printf 'Ym9iOnBhc3MxMjM=' | base64 --decode
# bob:pass123
```

These commands only demonstrate reversible encoding. The lab uses local HTTP for inspection; use HTTPS for any real credentials.

### Compare challenge, state, and Boot defaults

Stop the default app before starting another profile on the same port.

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087 --spring.profiles.active=basic-challenge'

curl -i http://localhost:18087/api/data
# 401 and WWW-Authenticate: Basic realm="My Application API", charset="UTF-8"
```

The realm is descriptive only. The response challenge is what permits a browser's native Basic popup. The current Spring Security version appends a UTF-8 charset parameter, so compare the header by prefix rather than assuming an exact whole value.

For session-backed Basic, the profile intentionally leaves the session policy at `IF_REQUIRED` and leaves CSRF enabled:

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087 --spring.profiles.active=stateful-basic --logging.level.dev.learn.springsecurity.httpbasic.ApiClientUserDetailsService=DEBUG'

COOKIE_JAR=$(mktemp)
trap 'rm -f "$COOKIE_JAR"' EXIT

curl -i -c "$COOKIE_JAR" -u api-reader:read-secret http://localhost:18087/api/data
# 200 and Set-Cookie: JSESSIONID=...

curl -i -b "$COOKIE_JAR" http://localhost:18087/api/data
# 200 for api-reader without an Authorization header; the context came from the session.
```

The debug lookup count increases for the first Basic authentication but not for the cookie-only request. If the same session already authenticates `api-reader`, a Basic header naming `api-reader` is skipped even if its password is wrong; a header naming `api-admin` triggers a new lookup. That is why a session-backed API is not equivalent to stateless Basic.

To inspect Boot's default, generated-user setup without the lab's custom security beans:

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087 --spring.profiles.active=boot-default'
```

Boot prints `Using generated security password: <random-uuid>` to the console and creates the user `user`; default web security enables both HTTP Basic and form login. That generated credential is for development only. Topic 1 covers Boot security auto-configuration in greater detail.

### Compare combined authentication with separate chains

The `mixed-login` profile deliberately installs Basic and form login in one stateless chain, mirroring the PDF's negotiation example:

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087 --spring.profiles.active=mixed-login'

curl -i -H 'Accept: text/html' http://localhost:18087/web/dashboard
# 302, Location: /login

curl -i -H 'Accept: application/json' http://localhost:18087/api/data
# 401 with WWW-Authenticate: Basic ...
```

Entry-point selection depends on request headers, so a client with unexpected `Accept` headers can get a redirect it does not handle. Also, stateless form login cannot persist a browser login across requests; this profile exists to expose the entry-point negotiation, not as the recommended UI/API design.

The `web-api-chains` profile gives each client type a separate ordered chain:

```bash
mvn -f modules/http-basic-digest-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.arguments='--server.port=18087 --spring.profiles.active=web-api-chains'

curl -i -H 'Accept: application/json' http://localhost:18087/api/data
# 401 JSON; no session and no WWW-Authenticate challenge in this JSON API setup.

curl -i -H 'Accept: text/html' http://localhost:18087/web/dashboard
# 302 to /login; the web chain uses form login and a session.
```

The API chain is `@Order(1)` and matches `/api/**`; the web chain is `@Order(2)` and handles the remaining routes. The API profile assumes explicit, non-browser Authorization headers. Do not infer that CSRF can be disabled for browser-managed Basic credentials merely because a chain is stateless.

### Digest: the protocol and why this lab does not enable it

Digest challenges with a nonce and expects a password-derived response instead of sending the password as Basic does. The simplified PDF formula is:

```text
HA1      = MD5(username:realm:password)
HA2      = MD5(method:digestURI)
response = MD5(HA1:nonce:HA2)
```

The server validates the response using a stored `HA1` (or an equivalent recoverable password representation); modern one-way BCrypt cannot be reversed to produce it. MD5 is broken for modern security needs, nonce/replay handling is difficult to implement correctly, and HTTPS already protects the transport. `DigestAuthenticationFilter` remains in the resolved Spring Security 7.2.1 library, but current availability is not a recommendation to use it. The lab intentionally does not create a digest-password store or configure that legacy filter.

### Failure variants and PDF practice checks

| PDF point / failure variant | Observable result in this lab |
|---|---|
| No credentials on a protected JSON API URL | JSON 401 from `exceptionHandling`'s `AuthenticationEntryPoint`. |
| Wrong Basic username/password | JSON 401 from the Basic filter's entry point; no provider detail is returned. |
| Malformed Base64 (`Authorization: Basic @@@invalid@@@`) | 401, not a controller error or 500. |
| Base64 decodes to text without a colon | 401; the filter cannot split it into username and password. |
| Unknown API client ID | `UsernameNotFoundException` is hidden behind the same generic 401 as a wrong secret. |
| Valid reader requests admin endpoint | 403 through `AccessDeniedHandler`, because authentication succeeded but authorization failed. |
| Valid request in stateless mode | No `JSESSIONID`; the next request must send Basic again. |
| Same request in `stateful-basic` mode | The session restores the `SecurityContext`; subsequent request can omit Basic. |
| Basic and form login together | HTML-looking request redirects to `/login`; JSON-looking request gets a Basic 401 challenge. |
| Missing `WWW-Authenticate` | 401 still occurs, but the browser's built-in Basic popup does not start. |
| Digest plus BCrypt | Cannot validate Digest's realm-specific HA1 from a one-way BCrypt hash. |

The PDF's practice-question answers are represented by these checks and facts:

1. `BasicAuthenticationFilter` extends `OncePerRequestFilter`, because it can inspect each request header rather than one login URL.
2. Failed Basic authentication normally returns 401 with `WWW-Authenticate`; it does not use form login's 302 failure redirect.
3. `bob:pass123` becomes `Basic Ym9iOnBhc3MxMjM=`; the colon is encoded with the credential string.
4. Stateless mode checks credentials on each request; Basic can skip a check for the same already-authenticated session principal; Base64 can be decoded without a key.
5. With Basic and form login in one chain, the HTML request is redirected to login while API-like JSON requests can receive a Basic 401; the request headers influence the chosen entry point.
6. Stateless BCrypt performance cost comes from repeating the password hash check. JWT is one alternative, but token lifecycle and validation are separate engineering concerns.
7. An authenticated reader denied the admin route follows `AuthorizationFilter` → `AccessDeniedException` → `ExceptionTranslationFilter` → `AccessDeniedHandler` → 403.
8. For `POST /login`, the earlier `UsernamePasswordAuthenticationFilter` handles the matching form request; it finishes with its own success/failure response before `BasicAuthenticationFilter` can process the same request.

### Try it yourself

1. Change the default chain from `STATELESS` to `IF_REQUIRED`. Repeat two `curl -u` requests with a cookie jar; observe that the second request can rely on the session. Then compare `stateful-basic`, which already makes the context repository behavior explicit.
2. In `ApiClientUserDetailsService`, temporarily return a cached `UserDetails` object instead of rebuilding it for each lookup. Run the repeated stateless authentication test: after a successful authentication, `ProviderManager` credential erasure can remove the cached object's password and make a later correct request fail. Restore the fresh-object behavior afterward.
3. Run `mixed-login` and vary `Accept: text/html` / `Accept: application/json`; then run `web-api-chains` and confirm that the API and UI behavior no longer depends on content-negotiating one shared chain.

**Files added:** the `http-basic-digest-authentication` module POM, seven production Java files, and seven test classes. The root POM now includes the module.

**Verified:** the module tests exercise stateless success and repeated password checks, JSON 401/403, malformed headers, user status, Basic challenge and realm, stateful session restoration and same-username behavior, mixed and separate chains, Boot's generated default user, and nested `OncePerRequestFilter` execution.
