package dev.learn.springsecurity.autoconfiguration;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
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
class DefaultSecurityAutoConfigurationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void defaultChainRequiresAuthenticationForEveryRequest() throws Exception {
        mockMvc.perform(get("/public").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void defaultInMemoryUserCanAuthenticate() throws Exception {
        mockMvc.perform(get("/public")
                        .with(httpBasic("learner", "labpass"))
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().string("public"));
    }

    @Test
    void defaultSecurityAlsoProtectsActuatorInfo() throws Exception {
        mockMvc.perform(get("/actuator/info").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }
}
