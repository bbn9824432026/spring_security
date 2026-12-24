package dev.learn.springsecurity.anonymous;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("anonymous-off")
class AnonymousDisabledProfileTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void permittedEndpointHasNoAuthenticationAndUnsafeNameAccessCrashes() throws Exception {
        mockMvc.perform(get("/user/home"))
                .andExpect(status().isFound());

        mockMvc.perform(get("/probe/mvc-authentication"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticationParameterNull").value(true));

        ServletException exception = assertThrows(
                ServletException.class,
                () -> mockMvc.perform(get("/probe/unsafe-name")));
        org.junit.jupiter.api.Assertions.assertEquals(NullPointerException.class, exception.getCause().getClass());
    }
}
