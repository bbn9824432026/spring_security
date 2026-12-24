package dev.learn.springsecurity.httpbasic;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;

import static org.junit.jupiter.api.Assertions.assertEquals;

class OncePerRequestFilterMechanicsTest {

    @Test
    void nestedDispatchOnTheSameRequestDoesNotRunFilterLogicTwice() throws Exception {
        AtomicInteger executions = new AtomicInteger();
        ProbeFilter filter = new ProbeFilter(executions);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        // A nested forward re-enters the filter before the outer invocation unwinds.
        FilterChain nestedDispatch = (nestedRequest, nestedResponse) ->
                filter.doFilter(nestedRequest, nestedResponse, new MockFilterChain());

        filter.doFilter(request, response, nestedDispatch);

        assertEquals(1, executions.get());
    }

    private static final class ProbeFilter extends OncePerRequestFilter {

        private final AtomicInteger executions;

        private ProbeFilter(AtomicInteger executions) {
            this.executions = executions;
        }

        @Override
        protected void doFilterInternal(
                HttpServletRequest request,
                HttpServletResponse response,
                FilterChain filterChain) throws ServletException, IOException {
            executions.incrementAndGet();
            filterChain.doFilter(request, response);
        }
    }
}
