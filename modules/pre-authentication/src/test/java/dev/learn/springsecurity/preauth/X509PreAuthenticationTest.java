package dev.learn.springsecurity.preauth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.x509;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("x509")
class X509PreAuthenticationTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void x509ExtractsTheUsernameFromTheSubjectCommonName() throws Exception {
        mockMvc.perform(get("/api/me").with(x509("classpath:x509-alice.pem")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.authorities", hasItem("ROLE_USER")));
    }

    @Test
    void anUnknownCertificateIdentityIsNotAValidLocalAccount() throws Exception {
        mockMvc.perform(get("/api/me").with(x509("classpath:x509-outside.pem")))
                .andExpect(status().isUnauthorized());
    }
}
