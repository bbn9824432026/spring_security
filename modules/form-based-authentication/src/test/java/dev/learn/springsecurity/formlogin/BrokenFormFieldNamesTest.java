package dev.learn.springsecurity.formlogin;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;

class BrokenFormFieldNamesTest {

    @Test
    void filterLooksUpExactlyTheConfiguredFormParameterNames() throws Exception {
        AtomicReference<Authentication> submittedToken = new AtomicReference<>();
        AuthenticationManager observingManager = authentication -> {
            submittedToken.set(authentication);
            return UsernamePasswordAuthenticationToken.authenticated(
                    authentication.getPrincipal(), null, List.of());
        };
        UsernamePasswordAuthenticationFilter filter =
                new UsernamePasswordAuthenticationFilter(observingManager);
        filter.setUsernameParameter("email");
        filter.setPasswordParameter("passwd");

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
        request.addParameter("username", "learner");
        request.addParameter("password", "learnpass");

        filter.attemptAuthentication(request, new MockHttpServletResponse());

        assertEquals("", submittedToken.get().getPrincipal());
        assertEquals("", submittedToken.get().getCredentials());
    }
}
