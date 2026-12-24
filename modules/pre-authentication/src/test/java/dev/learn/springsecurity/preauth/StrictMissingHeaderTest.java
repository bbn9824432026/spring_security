package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedCredentialsNotFoundException;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("strict-missing")
class StrictMissingHeaderTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void strictHeaderFailureEscapesBeforeExceptionTranslation() {
        Exception exception = assertThrows(Exception.class, () -> mockMvc.perform(get("/api/me")));
        assertTrue(hasCause(exception, PreAuthenticatedCredentialsNotFoundException.class));
    }

    private static boolean hasCause(Throwable throwable, Class<? extends Throwable> expectedType) {
        if (expectedType.isInstance(throwable)) {
            return true;
        }
        return throwable.getCause() != null && hasCause(throwable.getCause(), expectedType);
    }
}
