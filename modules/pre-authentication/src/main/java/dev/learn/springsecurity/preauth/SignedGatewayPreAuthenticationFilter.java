package dev.learn.springsecurity.preauth;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;

public final class SignedGatewayPreAuthenticationFilter extends AbstractPreAuthenticatedProcessingFilter {

    private static final Logger logger = LoggerFactory.getLogger(SignedGatewayPreAuthenticationFilter.class);
    private static final String VERIFIED_IDENTITY_ATTRIBUTE =
            SignedGatewayPreAuthenticationFilter.class.getName() + ".verifiedIdentity";

    private final HmacSignatureVerifier verifier;

    public SignedGatewayPreAuthenticationFilter(HmacSignatureVerifier verifier) {
        this.verifier = verifier;
    }

    @Override
    protected Object getPreAuthenticatedPrincipal(HttpServletRequest request) {
        var identity = verifier.verify(request);
        if (identity.isEmpty()) {
            if (hasAnyGatewayHeader(request)) {
                logger.warn("Rejected gateway pre-authentication headers: signature or timestamp was invalid");
            }
            // Returning null means "no pre-authentication"; later anonymous/authz filters choose the response.
            return null;
        }
        HmacSignatureVerifier.VerifiedGatewayIdentity verified = identity.get();
        request.setAttribute(VERIFIED_IDENTITY_ATTRIBUTE, verified);
        return verified.username();
    }

    @Override
    protected Object getPreAuthenticatedCredentials(HttpServletRequest request) {
        Object verified = request.getAttribute(VERIFIED_IDENTITY_ATTRIBUTE);
        if (verified instanceof HmacSignatureVerifier.VerifiedGatewayIdentity identity) {
            return identity.roles();
        }
        // The provider rejects null credentials even though these values are not passwords.
        return "N/A";
    }

    private static boolean hasAnyGatewayHeader(HttpServletRequest request) {
        return request.getHeader("X-Gateway-User") != null
                || request.getHeader("X-Gateway-Timestamp") != null
                || request.getHeader("X-Gateway-Roles") != null
                || request.getHeader("X-Gateway-Signature") != null;
    }
}
