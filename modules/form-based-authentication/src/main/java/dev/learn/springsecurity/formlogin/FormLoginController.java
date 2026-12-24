package dev.learn.springsecurity.formlogin;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.web.util.HtmlUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

@Controller
public class FormLoginController {

    @GetMapping(value = "/login", produces = "text/html")
    @ResponseBody
    public String loginPage(
            HttpServletRequest request,
            @RequestParam(required = false) String error,
            @RequestParam(required = false) String logout) {
        // Spring Security exposes a deferred CSRF token as a request attribute; rendering it
        // causes the session-bound token to be generated and included in the POST form.
        Object csrfAttribute = request.getAttribute(CsrfToken.class.getName());
        if (!(csrfAttribute instanceof CsrfToken csrfToken)) {
            throw new IllegalStateException("Spring Security did not expose a CSRF token");
        }

        String message = error != null
                ? "<p id=\"login-error\">Invalid username or password.</p>"
                : logout != null ? "<p id=\"logout-message\">You have been logged out.</p>" : "";

        return """
                <!doctype html>
                <html lang="en">
                <head><meta charset="utf-8"><title>Sign in</title></head>
                <body>
                  <h1>Sign in</h1>
                  %s
                  <form method="post" action="/login">
                    <input type="hidden" name="%s" value="%s">
                    <label>Username <input name="username" autocomplete="username"></label>
                    <label>Password <input type="password" name="password" autocomplete="current-password"></label>
                    <button type="submit">Sign in</button>
                  </form>
                </body>
                </html>
                """.formatted(
                message,
                HtmlUtils.htmlEscape(csrfToken.getParameterName()),
                HtmlUtils.htmlEscape(csrfToken.getToken()));
    }

    @GetMapping("/profile")
    @ResponseBody
    public String profile(Authentication authentication) {
        return "profile for " + authentication.getName();
    }

    @GetMapping("/dashboard")
    @ResponseBody
    public String dashboard(Authentication authentication) {
        return "dashboard for " + authentication.getName();
    }

    @GetMapping("/admin/home")
    @ResponseBody
    public String adminHome(Authentication authentication) {
        return "admin home for " + authentication.getName();
    }
}
