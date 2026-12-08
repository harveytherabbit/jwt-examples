package nl.digid.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Laat de volledige flow met Nimbus zien: sleutelpaar genereren, token uitgeven met
 * {@link NimbusTokenIssuer} en dat token valideren met {@link NimbusBearerTokenValidationFilter}.
 */
class NimbusTokenFlowTest {

    private KeyPair keyPair;
    private NimbusTokenIssuer issuer;
    private NimbusBearerTokenValidationFilter filter;

    @BeforeEach
    void setUp() throws NoSuchAlgorithmException {
        // 1. Een Ed25519-sleutelpaar, met de JDK (Java 15+). De issuer zet het om naar een Nimbus-JWK.
        //    In productie wordt dit één keer gegenereerd en bewaart de identity provider de private
        //    sleutel in een secret store. Alleen de publieke sleutel gaat naar de validators.
        keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();

        // 2. De issuer krijgt het hele sleutelpaar: de private helft om te ondertekenen, de publieke
        //    helft om de kid (RFC 7638-thumbprint) en de JWKS af te leiden.
        issuer = new NimbusTokenIssuer(keyPair, Duration.ofMinutes(15));

        // 3. De validator krijgt alleen het JWKS-document met de publieke sleutel, zoals dat in de
        //    ConfigMap staat. Daarmee kan hij verifiëren, maar zelf geen tokens maken.
        String jwks = issuer.publicJwks();
        filter = new NimbusBearerTokenValidationFilter(jwks);
    }

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void issuedTokenIsAcceptedAndAuthenticatesTheUser() throws Exception {
        // 4. Token uitgeven voor een gebruiker met zijn autorisaties.
        String token = issuer.generateToken("user-123", List.of(Authority.MAG_MIDDELEN_INZIEN));

        // 5. Het token als bearer token meesturen en door de filter halen.
        var request = new MockHttpServletRequest();
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        // 6. De filter heeft de gebruiker en zijn autorisaties in de SecurityContext gezet
        //    en het request doorgelaten.
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        assertThat(authentication).isNotNull();
        assertThat(authentication.getName()).isEqualTo("user-123");
        assertThat(authentication.getAuthorities())
          .extracting(GrantedAuthority::getAuthority)
          .containsExactly("MAG_MIDDELEN_INZIEN");
        assertThat(chain.getRequest()).as("request is doorgegeven").isNotNull();
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void tokenSignedWithAnotherKeyIsRejected() throws Exception {
        // Een token van een andere issuer (ander sleutelpaar) mag deze validator niet accepteren.
        var otherKeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String foreignToken = new NimbusTokenIssuer(otherKeyPair, Duration.ofMinutes(15))
          .generateToken("user-123", List.of(Authority.MAG_MIDDELEN_BEHEREN));

        var request = new MockHttpServletRequest();
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + foreignToken);
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).contains("invalid_token");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(chain.getRequest()).as("request is niet doorgegeven").isNull();
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        // Negatieve TTL: het token is al verlopen (ruim buiten de 30 seconden clock skew).
        String expiredToken = new NimbusTokenIssuer(keyPair, Duration.ofMinutes(-5))
          .generateToken("user-123", List.of(Authority.MAG_MIDDELEN_INZIEN));

        var request = new MockHttpServletRequest();
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + expiredToken);
        var response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getHeader(HttpHeaders.WWW_AUTHENTICATE)).contains("expired");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }
}
