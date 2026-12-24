package dev.learn.springsecurity.autoconfiguration;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.security.user.name=learner",
        "spring.security.user.password=labpass"
})
@AutoConfigureMockMvc
@ActiveProfiles("custom-security")
class CustomSecurityAutoConfigurationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void customChainAllowsOnlyTheExplicitPublicRoute() throws Exception {
        mockMvc.perform(get("/public").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().string("public"));

        mockMvc.perform(get("/private").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void bootStillProvidesItsDefaultUserWhenOnlyTheChainIsReplaced() throws Exception {
        mockMvc.perform(get("/private")
                        .with(httpBasic("learner", "labpass"))
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().string("private"));
    }

    @Test
    void customChainMustDefineItsOwnActuatorRules() throws Exception {
        mockMvc.perform(get("/actuator/health").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());

        mockMvc.perform(get("/actuator/info").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }
}
