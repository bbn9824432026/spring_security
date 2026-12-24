# Topic 6 — Pre-Authentication

**Source PDF:** `5. Pre_Authentication_Simple.md.pdf`
**Project assumptions:** Java 25, Maven, Spring Boot 4.2.1, Spring Security 7.2.1 as managed by Boot. This module continues the `SecurityFilterChain`, `SecurityContext`, and authorization behavior built in Topics 2–5.

## Part A — Conceptual explanation

1. **Physical and mechanical reality.** Before the request reaches a controller, the servlet container has accepted bytes on a socket and parsed HTTP headers, or completed TLS and attached a client certificate to the servlet request. `SecurityContextHolderFilter` loads a `SecurityContext` for the request thread. A pre-authentication filter then reads the identity supplied by the already-trusted gateway, container, or TLS layer. It creates an unverified `PreAuthenticatedAuthenticationToken` with a principal and non-null extra credentials, and calls its configured `AuthenticationManager`. `ProviderManager` selects `PreAuthenticatedAuthenticationProvider`; that provider does not compare a password. It calls `AuthenticationUserDetailsService.loadUserDetails(token)`, runs the account-status checks, and returns a verified authentication with authorities. The filter puts that result in the current `SecurityContext` and saves it using the filter's own `SecurityContextRepository`. The rest of the chain—including anonymous authentication, authorization, and the controller—then sees that identity.

   This filter normally belongs after context loading and before `AnonymousAuthenticationFilter`. If a context already has an authentication, the filter skips by default. When `checkForPrincipalChanges` is enabled, it reads the external identity again; a changed identity can invalidate the existing session before authenticating the new one. `AbstractPreAuthenticatedProcessingFilter` defaults to an `HttpSessionSecurityContextRepository`, independently of the session policy on `HttpSecurity`; a hand-built stateless filter must receive a `NullSecurityContextRepository` explicitly.

2. **What was difficult before.** In gateway, SSO, certificate, and container deployments, another system has already verified the user. Rechecking an app password is either impossible or duplicates the upstream authentication. Without a shared adapter, every integration would invent its own token, lookup, authority mapping, and failure handling. Pre-authentication gives the downstream app one standard token/provider path—but it also means the external identity source is now part of the app's authentication boundary.

3. **The deeper mechanism.** The parent filter is a `GenericFilterBean` using a template method: subclasses implement `getPreAuthenticatedPrincipal(request)` and `getPreAuthenticatedCredentials(request)`, while the parent performs token construction, request-detail attachment, manager invocation, context update, and repository save. The incoming token starts unauthenticated and has no authorities; the provider's return value is the authenticated token. `PreAuthenticatedAuthenticationProvider` supports only that token type, rejects null principal or credentials (quietly by default, or with `BadCredentialsException` when `throwExceptionWhenTokenRejected` is enabled), loads `UserDetails`, and checks enabled/locked/expired state. `UserDetailsByNameServiceWrapper` is the adapter for an ordinary `UserDetailsService`; it looks up the token name and ignores token credentials. A custom `AuthenticationUserDetailsService` receives the entire token and can use signed credential data such as a roles header.

   For X.509, the TLS implementation in the servlet container validates the peer certificate against its trust configuration and exposes the certificate chain at `jakarta.servlet.request.X509Certificate` (Jakarta/Spring Security 6+; Spring Security 5 used `javax.servlet.request.X509Certificate`). Spring Security's `X509AuthenticationFilter` extracts a username from the certificate Subject DN (the default regex is `CN=(.*?)(?:,|$)`) and sends it through the same provider path. For J2EE/container authentication, `J2eePreAuthenticatedProcessingFilter` reads `request.getUserPrincipal()` and a `J2eeBasedPreAuthenticatedWebAuthenticationDetailsSource` calls `request.isUserInRole(...)` for mapped roles. In this Spring Security version, `jee().mappableRoles("USER")` maps to the container role string `ROLE_USER`; configure the container and test request accordingly. The JEE shortcut derives authorities from container roles and does not need a `UserDetailsService`.

   A gateway header is only bytes from the client until the network path proves otherwise. An HMAC signature is computed over a canonical message and compared using `MessageDigest.isEqual`; a timestamp limits how long a captured signed request can be replayed, but does not stop replay within that time window. TLS/mTLS, network isolation, header stripping, and signed headers protect different parts of the trust boundary.

4. **How the concept works.** Pre-authentication does not authenticate the upstream system itself. It translates a trusted upstream assertion into Spring Security's normal authenticated token and authority model. Local user lookup can remain the source of permissions, or a separately signed role assertion can be consumed when that gateway is explicitly trusted to grant roles.

5. **The traps.**
   - A public client can send `X-Authenticated-User: admin` if it can reach an app that trusts that raw header. This is an authentication bypass, not a harmless user-input bug. Restrict ingress to the gateway, use mTLS, strip client-supplied identity headers, and/or verify signed headers.
   - Never treat pre-auth credentials as a password. The provider does not check them, but null credentials cause the provider to reject the token. Use `"N/A"` when there is no extra data.
   - A `RequestHeaderAuthenticationFilter` bean is not automatically placed in the Spring Security chain. Add it with `addFilterBefore(...)`; avoid also letting Boot register the same `Filter` as a container filter.
   - `afterPropertiesSet()` validates a filter's `AuthenticationManager`. Spring calls it for managed beans, not for an object created with `new`; set required properties and call it yourself.
   - `exceptionIfHeaderMissing` defaults to `true`. That is unsuitable for a mixed public/API login path: the missing-header exception occurs while the filter reads the principal, before the filter's authentication-failure handling and before `ExceptionTranslationFilter`, and can become a 500. Use `false` when requests without gateway identity should continue as anonymous.
   - A session can preserve an authenticated pre-authentication context on a later request that has no identity header. For a gateway API, use stateless session and context policies and set the hand-built filter's repository to `NullSecurityContextRepository`.
   - `checkForPrincipalChanges` defaults to `false`; an SSO switch between users can otherwise leave the old session identity in place. Enabling it with `invalidateSessionOnPrincipalChange` makes the filter re-authenticate a changed principal and invalidate the old session.
   - For X.509, Spring reads a request attribute; it does not configure TLS trust. A broad/default truststore is not an identity policy. If TLS terminates at a proxy, the app does not receive the original certificate unless the proxy forwards an assertion—which must then be protected like any other header.
   - `client-auth=want` asks for a client certificate but permits a request without one; `need` prevents a client without a certificate from connecting. Do not mistake a TLS handshake failure for an HTTP 401.
   - A user lookup must reject unknown users. A demo that builds a `UserDetails` for every submitted username turns any trusted-header mistake into arbitrary identity creation.

6. **How to observe it.** Run the default lab and request `/api/me` with and without `X-Authenticated-User`; inspect the token class, principal, and authorities. `/api/admin/report` distinguishes a 403 for an authenticated user without `ROLE_ADMIN` from the 401 for a missing/invalid identity. Tests inspect the actual filter chain order and prove no session cookie is created in the stateless profile. Other isolated profiles demonstrate signed-header tampering and stale timestamps, X.509 Subject extraction, container roles, a session that keeps an identity after the header disappears, principal-change invalidation, and the strict missing-header failure.

## Part B — Hands-on lab

**Module:** `modules/pre-authentication/`. It is independently runnable and contains a stateless raw-header gateway example by default, plus `signed-gateway`, `x509`, `x509-live`, `jee`, `stateful`, `principal-change`, and `strict-missing` profiles. The raw-header profile is intentionally only a local trust-boundary demonstration; do not expose it directly to untrusted clients.

### APIs, types, settings, and commands in scope

| API / type / setting | Purpose |
|---|---|
| `AbstractPreAuthenticatedProcessingFilter` | Template-method base that extracts an external principal/credentials pair, authenticates it, and updates the context. |
| `getPreAuthenticatedPrincipal(request)` | Subclass hook for identity from a header, client certificate, or container principal. |
| `getPreAuthenticatedCredentials(request)` | Subclass hook for non-password supplementary data; must not return `null`. |
| `PreAuthenticatedAuthenticationToken` | Carries an unverified external identity before provider authentication and a verified identity afterward. |
| `AuthenticationManager`, `ProviderManager` | Dispatch the incoming token to an `AuthenticationProvider`. |
| `PreAuthenticatedAuthenticationProvider` | Loads the local user and authorities; never verifies a password. |
| `supports(...)` | Provider check that accepts `PreAuthenticatedAuthenticationToken`. |
| `setPreAuthenticatedUserDetailsService(...)` | Supplies the user lookup used by the provider. |
| `AuthenticationUserDetailsService<T>` | Receives the complete authentication token, including details and credentials. |
| `UserDetailsService` | Conventional username-only user lookup and common authority source. |
| `UserDetailsByNameServiceWrapper<T>` | Adapts `UserDetailsService` to `AuthenticationUserDetailsService`; calls `loadUserByUsername(token.getName())`. |
| `setThrowExceptionWhenTokenRejected(true)` | Changes null principal/credentials from a quiet provider refusal to `BadCredentialsException`. |
| `UserDetailsChecker` / account flags | Provider verifies enabled, unlocked, and unexpired account state after lookup. |
| `RequestHeaderAuthenticationFilter` | Built-in filter that reads the principal from an HTTP header; default header is `SM_USER`. |
| `setPrincipalRequestHeader(...)` | Selects the incoming identity header. |
| `setCredentialsRequestHeader(...)` | Selects an optional extra-data header; without it the filter supplies `"N/A"`. |
| `setExceptionIfHeaderMissing(false)` | Lets a request with no identity header continue through the chain. |
| `PreAuthenticatedCredentialsNotFoundException` | Exception thrown by the header filter when a required principal header is absent. |
| `afterPropertiesSet()` | Validates required filter properties, including the `AuthenticationManager`; call it on filters created with `new`. |
| `SecurityFilterChain.addFilterBefore(...)` | Places manually built pre-authentication before `UsernamePasswordAuthenticationFilter` and therefore before anonymous authentication. |
| `SecurityContextHolderFilter`, `SecurityContextHolder` | Load the request context and expose the current authentication to the request thread. |
| `SecurityContextRepository` | Controls whether the filter saves the authenticated context between requests. |
| `NullSecurityContextRepository` | Does not persist the filter's result; appropriate with a stateless gateway API. |
| `HttpSessionSecurityContextRepository` | Persists the result in an HTTP session for a stateful example. |
| `SessionCreationPolicy.STATELESS` | Prevents session-based authentication state in the security chain. |
| `setCheckForPrincipalChanges(true)` | Re-reads the upstream principal when a context already has an authentication. |
| `setInvalidateSessionOnPrincipalChange(true)` | Invalidates the previous session when the upstream principal changes. |
| `setContinueFilterChainOnUnsuccessfulAuthentication(true)` | Default behavior: clear the context and continue so normal anonymous/authorization handling applies. |
| `X509AuthenticationFilter` / `http.x509(...)` | Extracts the peer certificate from the servlet request and invokes pre-authentication. |
| `subjectPrincipalRegex(...)` | Extracts the username from the certificate Subject DN; lab default captures the CN. |
| `jakarta.servlet.request.X509Certificate` | Jakarta servlet request attribute where the container exposes the certificate chain. |
| `server.ssl.key-store` | Holds the server certificate/private key for TLS. |
| `server.ssl.trust-store` | Contains the certificate authorities or client certificates the server trusts. |
| `server.ssl.client-auth=want` / `need` | Requests an optional client certificate or requires one at the TLS handshake. |
| `J2eePreAuthenticatedProcessingFilter` / `http.jee(...)` | Reads container-managed `request.getUserPrincipal()` and maps container roles. |
| `jee().mappableRoles(...)` | Lists container roles; Spring maps `"USER"` to `"ROLE_USER"` and checks the corresponding container role. |
| `jee().mappableAuthorities(...)` | Supplies exact role/authority names when explicit mapping is needed. |
| `J2eeBasedPreAuthenticatedWebAuthenticationDetailsSource` | Calls `request.isUserInRole(...)` and adds mapped authorities to authentication details. |
| `WebXmlMappableAttributesRetriever` | Reads role mappings from `web.xml`; often absent in Boot applications. |
| `csrf(AbstractHttpConfigurer::disable)` | Disables CSRF for the lab's stateless header APIs; keep CSRF protection when browser session cookies authenticate state-changing requests. |
| `HmacSHA256` / `Mac` | Computes the gateway signature over the canonical identity, timestamp, and roles. |
| `MessageDigest.isEqual(...)` | Compares signature bytes without ordinary early-exit string comparison. |
| `X-Gateway-Timestamp` | Bounds the accepted age of a signed assertion; this lab allows 30 seconds of clock skew. |
| `mvn -f modules/pre-authentication/pom.xml test` | Tests only the pre-authentication module. |
| `mvn -f modules/pre-authentication/pom.xml spring-boot:run` | Runs the module's default stateless header lab. |

### Runnable code and source map

All topic code is in the workspace:

- [Root Maven reactor](../pom.xml)
- [Module POM](../modules/pre-authentication/pom.xml)
- [Application entry point](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/PreAuthenticationLabApplication.java)
- [Security chains, provider setup, stateless/stateful settings, X.509 and JEE DSL](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/PreAuthenticationSecurityConfiguration.java)
- [Identity and authorization endpoints](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/PreAuthenticationLabController.java)
- [Timestamped HMAC verifier and canonical payload](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/HmacSignatureVerifier.java)
- [Custom template-method filter for signed gateway headers](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/SignedGatewayPreAuthenticationFilter.java)
- [Custom token-aware lookup that reads signed roles and still rejects unknown local users](../modules/pre-authentication/src/main/java/dev/learn/springsecurity/preauth/SignedGatewayUserDetailsService.java)
- [Live TLS settings for the generated local X.509 certificates](../modules/pre-authentication/src/main/resources/application-x509-live.properties)
- [Raw header authentication, local permissions, filter order, and stateless behavior tests](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/HeaderPreAuthenticationTest.java)
- [HMAC signature, timestamp, role-tampering, and user-lookup tests](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/SignedGatewayPreAuthenticationTest.java)
- [X.509 subject parsing tests and public-only certificate fixtures](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/X509PreAuthenticationTest.java)
- [Container principal and role mapping tests](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/ContainerPreAuthenticationTest.java)
- [Stateful stale-header and principal-change tests](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/StatefulPreAuthenticationTest.java), [change profile](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/PrincipalChangePreAuthenticationTest.java)
- [Required-header exception test](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/StrictMissingHeaderTest.java)
- [Provider null-token and rejection-setting tests](../modules/pre-authentication/src/test/java/dev/learn/springsecurity/preauth/PreAuthenticatedProviderTest.java)

The local directory contains `alice` (`ROLE_USER`), `admin` (`ROLE_USER`, `ROLE_ADMIN`), `bob` (`ROLE_USER`), and a disabled `blocked` account. Their encoded placeholder passwords are not used by pre-authentication; the provider uses account status and authorities, not a password check.

The `UserDetails` defaults mean enabled, account not expired, credentials not expired, and not locked. If a custom service builds a user directly, preserve the real account flags instead of blindly marking every record valid. The default header chains disable CSRF because these demo API credentials are explicit headers and their session/context policies are stateless; the stateful profile leaves CSRF enabled.

### Run the default header lab

From the repository root:

```bash
export JAVA_HOME=/usr/lib/jvm/jdk-25.0.1
export PATH="$JAVA_HOME/bin:$PATH"

mvn -f modules/pre-authentication/pom.xml test
mvn -f modules/pre-authentication/pom.xml spring-boot:run
```

In another terminal:

```bash
curl -i http://localhost:8080/api/public/ping
curl -i http://localhost:8080/api/me
curl -i -H 'X-Authenticated-User: alice' http://localhost:8080/api/me
curl -i -H 'X-Authenticated-User: alice' http://localhost:8080/api/admin/report
curl -i -H 'X-Authenticated-User: admin' http://localhost:8080/api/admin/report
curl -i -H 'X-Authenticated-User: blocked' http://localhost:8080/api/me
```

Expected observations:

| Request | Expected result | Mechanism being observed |
|---|---|---|
| Public ping, no header | `200`, `{"status":"public"}` | `permitAll()` allows the route without an upstream identity. |
| `/api/me`, no header | `401` | The pre-auth filter declines to authenticate, anonymous authentication fills the context, and the configured entry point answers the protected route. |
| `/api/me` with `alice` | `200`; name `alice`, authority `ROLE_USER`, token type `PreAuthenticatedAuthenticationToken` | Header filter → manager → provider → local `UserDetailsService`. |
| Admin report with `alice` | `403` | Authentication succeeded; the local user lacks `ROLE_ADMIN`. |
| Admin report with `admin` | `200` | Local `UserDetails` supplies the admin authority. |
| `/api/me` with disabled `blocked` | `401` | The provider's account checker refuses the local account; the filter continues anonymously. |

The raw-header lab deliberately accepts `X-Authenticated-User: admin` from the caller. It proves why this filter must sit behind a trusted gateway boundary; do not interpret a successful local curl as a safe production deployment.

### Signed gateway profile: HMAC and token-aware role lookup

The signed profile signs the exact UTF-8 message `username + "\n" + timestamp + "\n" + roles`, requires all four headers, limits timestamps to ±30 seconds, and uses constant-time byte comparison. The `AuthenticationUserDetailsService` receives the whole pre-auth token, verifies that the username exists locally, then maps the signed role header. The example permits only `ROLE_USER` and `ROLE_ADMIN`.

The fallback secret in code is deliberately a local-lab value. For a local profile run, override it with an environment secret of at least 32 bytes:

```bash
export LAB_GATEWAY_HMAC_SECRET='replace-with-a-random-secret-of-at-least-32-bytes'
mvn -f modules/pre-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.profiles=signed-gateway
```

This Python request signs the assertion and calls the running endpoint:

```bash
python3 - <<'PY'
import base64, hashlib, hmac, json, os, time, urllib.request

secret = os.environ.get(
    "LAB_GATEWAY_HMAC_SECRET",
    "local-development-only-secret-value-change-me",
).encode()
username = "admin"
timestamp = str(int(time.time()))
roles = "ROLE_USER,ROLE_ADMIN"
message = f"{username}\n{timestamp}\n{roles}".encode()
signature = base64.urlsafe_b64encode(
    hmac.new(secret, message, hashlib.sha256).digest()
).decode().rstrip("=")
request = urllib.request.Request(
    "http://localhost:8080/api/me",
    headers={
        "X-Gateway-User": username,
        "X-Gateway-Timestamp": timestamp,
        "X-Gateway-Roles": roles,
        "X-Gateway-Signature": signature,
    },
)
with urllib.request.urlopen(request) as response:
    print(response.status, response.read().decode())
PY
```

Expected: HTTP `200`, identity `admin`, and authorities `ROLE_ADMIN` and `ROLE_USER`. The tests also prove that changing roles without recomputing the signature, using a stale timestamp, or naming a user absent from the local directory results in `401`. A request replayed inside the 30-second window is still valid; use a one-time nonce or another replay-control mechanism if that threat matters.

### Stateful behavior and identity changes

`AbstractPreAuthenticatedProcessingFilter` itself starts with an `HttpSessionSecurityContextRepository`. The `stateful` profile makes this persistence explicit and leaves `checkForPrincipalChanges` off:

```bash
mvn -f modules/pre-authentication/pom.xml spring-boot:run \
  -Dspring-boot.run.profiles=stateful
```

```bash
curl -i -c /tmp/preauth-cookies.txt \
  -H 'X-Authenticated-User: alice' http://localhost:8080/api/me
curl -i -b /tmp/preauth-cookies.txt http://localhost:8080/api/me
```

Both responses identify `alice`; the second request needs only the session cookie because the filter sees an existing authentication and skips. This is why a stolen session can preserve the identity after the gateway header is gone.

Switch to `principal-change` and send `X-Authenticated-User: bob` while reusing Alice's cookie. With `checkForPrincipalChanges=true` and `invalidateSessionOnPrincipalChange=true`, the filter detects the new principal, invalidates the old session, and saves Bob's authentication. The integration test asserts both the new identity and old-session invalidation.

### X.509 client certificate lab

The `x509` security profile is tested with a certificate attached to the mock servlet request. That proves Spring's Subject-DN extraction and local lookup, not the TLS handshake. To observe the full container path, create throwaway local certificates from the repository root:

```bash
mkdir -p modules/pre-authentication/target/x509
cd modules/pre-authentication

keytool -genkeypair -alias server -keyalg RSA -keysize 2048 -validity 365 \
  -storetype PKCS12 -keystore target/x509/server.p12 \
  -storepass changeit -keypass changeit -dname 'CN=localhost' \
  -ext 'SAN=dns:localhost,ip:127.0.0.1' -noprompt
keytool -exportcert -rfc -alias server -keystore target/x509/server.p12 \
  -storepass changeit -file target/x509/server.pem

keytool -genkeypair -alias client -keyalg RSA -keysize 2048 -validity 365 \
  -storetype PKCS12 -keystore target/x509/client.p12 \
  -storepass changeit -keypass changeit -dname 'CN=alice, OU=Engineering, O=Example, C=US' \
  -noprompt
keytool -exportcert -rfc -alias client -keystore target/x509/client.p12 \
  -storepass changeit -file target/x509/client.pem
keytool -importcert -noprompt -alias lab-client -file target/x509/client.pem \
  -keystore target/x509/truststore.p12 -storetype PKCS12 -storepass changeit

mvn spring-boot:run -Dspring-boot.run.profiles=x509,x509-live
```

In another terminal, with the working directory still `modules/pre-authentication`:

```bash
curl --cacert target/x509/server.pem https://localhost:8443/api/me
curl --cacert target/x509/server.pem --cert-type P12 \
  --cert target/x509/client.p12:changeit https://localhost:8443/api/me
```

With `server.ssl.client-auth=want`, no client certificate can complete TLS but receives HTTP `401` on `/api/me`; the client certificate request authenticates as `alice` and returns `200` with `ROLE_USER` (and Spring Security 7.2.1's `FACTOR_X509` authority). Change the setting to `need` to see the no-certificate case fail during the TLS handshake, before an HTTP response exists. The committed test certificate fixtures contain public certificates only; the private keys created above stay under `target/` and are not committed.

### Container-managed authentication

Run the `jee` profile to build the `http.jee(...)` chain, but note that embedded Boot Tomcat does not create container logins. The MockMvc tests attach a principal and roles to the request to model what an externally configured servlet container would supply:

```bash
mvn -f modules/pre-authentication/pom.xml test \
  -Dtest=ContainerPreAuthenticationTest
```

The test sees `ROLE_USER` for a container request whose `isUserInRole("ROLE_USER")` returns true. For a deployed WAR, configure the external container's realm/identity integration as well; the Spring DSL alone cannot create a container login.

For custom role discovery, the long form is `J2eePreAuthenticatedProcessingFilter` plus `J2eeBasedPreAuthenticatedWebAuthenticationDetailsSource`: configure a `MappableAttributesRetriever` and (if needed) an `Attributes2GrantedAuthoritiesMapper`, pass that details source to `filter.setAuthenticationDetailsSource(...)`, set the manager, call `afterPropertiesSet()`, then add the filter before `UsernamePasswordAuthenticationFilter`. Constructing the details source without attaching it to the filter has no effect. `WebXmlMappableAttributesRetriever` can read declarations from `web.xml`, but a Boot app commonly has no such file, so an explicit role list is usually clearer.

### Deliberately broken and contrasting variants

| Variant | Run/observe | Why it is broken or different |
|---|---|---|
| Raw user header from an untrusted client | Default profile: send `X-Authenticated-User: admin` directly | The app trusts the caller-supplied identity with no password check. This is only safe behind an enforced gateway boundary. |
| Wrong/tampered signed assertion | `mvn -f modules/pre-authentication/pom.xml test -Dtest=SignedGatewayPreAuthenticationTest` | Any alteration to username, timestamp, or roles invalidates HMAC; the request continues unauthenticated and receives 401. |
| Missing required header | `mvn -f modules/pre-authentication/pom.xml test -Dtest=StrictMissingHeaderTest` | The strict profile leaves `exceptionIfHeaderMissing=true`; the filter throws while extracting the principal, outside `ExceptionTranslationFilter`'s reach. The test observes the thrown `PreAuthenticatedCredentialsNotFoundException`. |
| Session with no identity header on the next request | `stateful` profile | Session repository restores the first identity; the filter skips because principal-change checking is off. |
| Principal changes inside the same session | `principal-change` profile | The filter notices the new header, invalidates the old session, and authenticates the changed identity. |
| Null token credentials | `PreAuthenticatedProviderTest` | Default provider behavior is to refuse the token without returning an authenticated user; enabling `throwExceptionWhenTokenRejected` throws `BadCredentialsException`. |
| Filter omitted from the chain | Do not call `.addFilterBefore(...)` in a local experiment | A filter object or bean existing in the application context does not imply it is in Spring Security's `SecurityFilterChain`. |

If a filter must be a bean, disable its duplicate servlet-container registration with a `FilterRegistrationBean`:

```java
@Bean
FilterRegistrationBean<RequestHeaderAuthenticationFilter> disableContainerRegistration(
        RequestHeaderAuthenticationFilter filter) {
    FilterRegistrationBean<RequestHeaderAuthenticationFilter> registration =
            new FilterRegistrationBean<>(filter);
    registration.setEnabled(false);
    return registration;
}
```

The lab instead creates filters inside the chain configuration, explicitly sets their manager/repository, calls `afterPropertiesSet()`, and installs them once before `UsernamePasswordAuthenticationFilter`.

Before deploying any pre-authentication path, check each boundary:

- Is the gateway/container/certificate source actually trusted, and can clients bypass it to reach the app?
- Are spoofed identity headers stripped, blocked by network rules, protected by mTLS, or signature-checked?
- Is the stateful/stateless policy intentional, and does a hand-built filter use the matching context repository?
- Should `checkForPrincipalChanges` be enabled for an SSO that can switch users within a session?
- Are missing headers allowed for mixed routes, and can credentials ever be `null`?
- Does local lookup reject unknown/disabled users and grant only intended authorities?
- For X.509, is TLS configured at the actual servlet container and is its truststore restricted to the intended issuing authority?

### PDF coverage map and practice answers

| PDF section | Covered by |
|---|---|
| 5.1 core idea and gateway/container/X.509/SSO sources | Part A and the module profiles above. |
| 5.2 abstract filter, both hooks, flow, principal changes, session invalidation | Part A, configuration, stateful profiles, and tests. |
| 5.3 token principal/credentials/authorities and authenticated state | Provider explanation, `/api/me`, and provider tests. |
| 5.4 provider, token rejection, account checks, wrapper vs full-token lookup | Provider tests, default `UserDetailsByNameServiceWrapper`, signed custom service. |
| 5.5 X.509 TLS, request attribute, Subject regex, truststore, proxy termination | X.509 profile/test and generated-cert run instructions. |
| 5.6 header filter, missing header, spoofing protections, signed headers/replay | Default and signed profiles, threat explanation, runnable HMAC request. |
| 5.7 J2EE principal/roles, shortcut and container limitation | JEE DSL profile and mocked container tests. |
| 5.8 stateful/stateless, changed identity | Explicit session repositories and two state profiles. |
| 5.9 `UserDetailsByNameServiceWrapper` | Default filter/provider setup and API table. |
| Examples 1–6 and common mistakes | Runnable implementations, profiles, and deliberate variants above. |
| Practice Q1–Q8 | Answers below. |

1. **Q1:** B — pre-authentication reads an externally established identity and builds a Spring authentication token; it does not check the user's password.
2. **Q2:** B — implement `getPreAuthenticatedPrincipal()` and `getPreAuthenticatedCredentials()`.
3. **Q3:** B, C, E — the provider loads user details, supports the pre-auth token, and checks account status; it does not compare passwords.
4. **Q4:** The app trusts a spoofable header, allowing a caller to assert `admin`. Restrict ingress, use mTLS, strip incoming identity headers, and/or verify a signature.
5. **Q5:** With `exceptionIfHeaderMissing=true`, `PreAuthenticatedCredentialsNotFoundException` is thrown while reading the principal; it is not translated by `ExceptionTranslationFilter` and can become a server error.
6. **Q6:** `john.doe@acme.com` — the default Subject regex captures the text after `CN=` through the next comma or end.
7. **Q7:** Usually before `UsernamePasswordAuthenticationFilter`: after context loading, and before `AnonymousAuthenticationFilter` can populate an empty context.
8. **Q8:** With `checkForPrincipalChanges=true`, Alice's stored principal differs from header Bob; the filter invalidates Alice's old session when configured to do so and authenticates Bob.

### Try it yourself

1. Change the raw header name or omit it, then repeat the default-profile requests. Observe when the filter declines the request and when the strict profile throws instead.
2. In the signed profile, modify just the timestamp or role list without changing the signature. Re-run the request; it must stop authenticating. Then sign a fresh role list and see how a trusted gateway assertion changes the authority set.
3. Compare `stateful` and `principal-change`: first omit the header on request two, then change it from Alice to Bob. Confirm the session behavior changes only when the filter checks the principal.

### Topic delta

- Added `modules/pre-authentication/` with an independently runnable Spring Boot module, the default header pre-auth chain, HMAC-signed gateway path, X.509/JEE DSLs, session profiles, and focused tests.
- Added `doc/topic-6-pre-authentication.md`.
- Added the module to the root Maven reactor in `pom.xml`.
