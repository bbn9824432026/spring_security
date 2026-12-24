package dev.learn.springsecurity.anonymous;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("unsafe-early-filter")
class EarlyFilterTrapTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void filterBeforeAnonymousAuthenticationSeesNullAndThrows() {
        assertThrows(NullPointerException.class, () -> mockMvc.perform(get("/public/hello")));
    }
}
