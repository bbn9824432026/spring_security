package dev.learn.springsecurity.corearchitecture;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

final class ChainMarkerFilter extends OncePerRequestFilter {

    private final String chainName;

    ChainMarkerFilter(String chainName) {
        this.chainName = chainName;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        // This marker runs inside the selected chain, even for permitAll requests.
        response.setHeader("X-Security-Chain", chainName);
        filterChain.doFilter(request, response);
    }
}
