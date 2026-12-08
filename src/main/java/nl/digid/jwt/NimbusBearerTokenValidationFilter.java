package nl.digid.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyType;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.BadJWSException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.ExpiredJWTException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.text.ParseException;
import java.util.List;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Valideert Ed25519-getekende bearer tokens ({@code "alg":"EdDSA"}, RFC 8037) met Nimbus.
 * <p>
 * Nimbus' {@code DefaultJWTProcessor} kan geen Ed25519 verifiëren: zijn key selector zet JWK's om
 * naar {@code java.security.Key}, en dat wordt voor OKP-sleutels niet ondersteund. Daarom doet deze
 * filter dezelfde stappen expliciet: JWS parsen, algoritme en {@code typ} controleren, de sleutel
 * op {@code kid} opzoeken, de handtekening verifiëren met {@link Ed25519Verifier} (via Tink) en
 * daarna pas de claims controleren.
 */
public class NimbusBearerTokenValidationFilter extends OncePerRequestFilter {

    private static final Logger LOG = LoggerFactory.getLogger(NimbusBearerTokenValidationFilter.class);

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String AUTHORIZATIONS_CLAIM = "authorizations";
    private static final String ISSUER = "logius.digid";
    private static final int MAX_CLOCK_SKEW_SECONDS = 30;

    private static final JWSAlgorithm ALGORITHM = JWSAlgorithm.EdDSA;

    private final JWKSource<SecurityContext> jwkSource;
    private final DefaultJWTClaimsVerifier<SecurityContext> claimsVerifier;
    // Net als DefaultJWTProcessor: alleen "typ":"JWT" of geen typ.
    private final JOSEObjectTypeVerifier<SecurityContext> typeVerifier = DefaultJOSEObjectTypeVerifier.JWT;
    private final SecurityContextHolderStrategy securityContextHolderStrategy =
      SecurityContextHolder.getContextHolderStrategy();
    private final WebAuthenticationDetailsSource authenticationDetailsSource =
      new WebAuthenticationDetailsSource();

    /**
     * @param jwksJson het JWKS-document uit de ConfigMap, met uitsluitend publieke sleutels.
     *                 Daarmee kan alleen geverifieerd worden, dus een gecompromitteerde resource
     *                 server kan geen tokens aanmaken.
     * @throws IllegalArgumentException als de JWKS ongeldig of leeg is, een private sleutel bevat, of
     *                                  een item dat geen Ed25519-sleutel is, of een item waarvan de {@code kid}
     *                                  ontbreekt of niet de RFC 7638-thumbprint van die sleutel is: falen bij het
     *                                  opstarten, niet per request
     */
    public NimbusBearerTokenValidationFilter(String jwksJson) {
        this.claimsVerifier = new DefaultJWTClaimsVerifier<>(
          new JWTClaimsSet.Builder().issuer(ISSUER).build(),
          Set.of("sub", "exp", "iat")
        );
        claimsVerifier.setMaxClockSkew(MAX_CLOCK_SKEW_SECONDS);

        // verify() matcht de "kid"-header van elk token met deze set. Als de sleutels ooit via de
        // JWKS-URL van de issuer komen in plaats van een ConfigMap, verandert alleen deze regel:
        //   JWKSourceBuilder.create(new URL("https://idp.example/.well-known/jwks.json")).build()
        this.jwkSource = new ImmutableJWKSet<>(parsePublicKeys(jwksJson));
    }

    private static JWKSet parsePublicKeys(String jwksJson) {
        if (jwksJson == null || jwksJson.isBlank()) {
            throw new IllegalArgumentException("JWKS is empty");
        }
        JWKSet jwks;
        try {
            jwks = JWKSet.parse(jwksJson);
        } catch (ParseException e) {
            throw new IllegalArgumentException("JWKS is not valid JSON / RFC 7517", e);
        }
        if (jwks.getKeys().isEmpty()) {
            throw new IllegalArgumentException("JWKS contains no keys");
        }
        for (JWK jwk : jwks.getKeys()) {
            if (jwk.isPrivate()) {
                // De private sleutel is in de config gelekt: weiger op te starten in plaats van hem stilletjes te verwijderen.
                throw new IllegalArgumentException("JWKS entry '" + jwk.getKeyID() + "' contains a private key");
            }
            // Alleen Ed25519 wordt geaccepteerd; een RSA/EC-sleutel (of X25519, Ed448) is een configuratiefout.
            if (!(jwk instanceof OctetKeyPair okp) || !Curve.Ed25519.equals(okp.getCurve())) {
                throw new IllegalArgumentException("JWKS entry '" + jwk.getKeyID() + "' is not an Ed25519 key");
            }
            // De kid moet de RFC 7638-thumbprint van de sleutel zijn. Een afwijkende kid (typefout,
            // handmatig verzonnen, verkeerde sleutel erbij geplakt) laat de app dus niet opstarten.
            String thumbprint;
            try {
                thumbprint = jwk.computeThumbprint().toString();
            } catch (JOSEException e) {
                throw new IllegalArgumentException("Cannot compute thumbprint of JWKS entry '" + jwk.getKeyID() + "'", e);
            }
            if (!thumbprint.equals(jwk.getKeyID())) {
                throw new IllegalArgumentException(
                  "JWKS entry kid '" + jwk.getKeyID() + "' is not its RFC 7638 thumbprint '" + thumbprint + "'");
            }
        }
        return jwks;
    }

    /**
     * Controleert handtekening en claims van het token. Thread-safe: deelt alleen onveranderlijke state.
     *
     * @throws ExpiredJWTException als het token verlopen is
     */
    private JWTClaimsSet verify(String token) throws ParseException, BadJOSEException, JOSEException {
        // Gooit een ParseException voor alles wat geen JWS is, dus ook voor "alg":"none" (unsecured JWT).
        var jwt = SignedJWT.parse(token);
        var header = jwt.getHeader();

        // Alleen EdDSA wordt geaccepteerd; andere algoritmes worden afgewezen vóór er een sleutel wordt gezocht.
        if (!ALGORITHM.equals(header.getAlgorithm())) {
            throw new BadJOSEException("Unexpected JWS algorithm " + header.getAlgorithm());
        }
        typeVerifier.verify(header.getType(), null);

        var matcher = new JWKMatcher.Builder()
          .keyType(KeyType.OKP)
          .curve(Curve.Ed25519)
          .keyID(header.getKeyID())
          .keyUses(KeyUse.SIGNATURE, null)
          .algorithms(ALGORITHM, null)
          .publicOnly(true)
          .build();
        var candidates = jwkSource.get(new JWKSelector(matcher), null);
        if (candidates.isEmpty()) {
            throw new BadJOSEException("No key in JWKS for kid '" + header.getKeyID() + "'");
        }
        for (JWK candidate : candidates) {
            // Ed25519Verifier wijst ook tokens met onbekende "crit"-headers af.
            if (jwt.verify(new Ed25519Verifier(candidate.toOctetKeyPair()))) {
                // Pas na een geldige handtekening de claims vertrouwen en controleren.
                var claims = jwt.getJWTClaimsSet();
                claimsVerifier.verify(claims, null);
                return claims;
            }
        }
        throw new BadJWSException("Signed JWT rejected: Invalid signature");
    }

    @Override
    protected void doFilterInternal(
      HttpServletRequest request,
      HttpServletResponse response,
      FilterChain chain
    ) throws ServletException, IOException {
        var header = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (header == null || !header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            chain.doFilter(request, response);
            return;
        }

        var token = header.substring(BEARER_PREFIX.length()).trim();

        JWTClaimsSet claims;
        List<GrantedAuthority> authorities;
        try {
            claims = verify(token);
            authorities = toAuthorities(claims);
        } catch (ExpiredJWTException e) {
            reject(response, "The access token expired");
            return;
        } catch (ParseException | BadJOSEException | JOSEException | IllegalArgumentException e) {
            LOG.debug("Rejected bearer token: {}", e.getMessage());
            reject(response, "The access token is invalid");
            return;
        }

        var authentication = UsernamePasswordAuthenticationToken.authenticated(
          claims.getSubject(),
          null,
          authorities
        );
        authentication.setDetails(authenticationDetailsSource.buildDetails(request));

        var context = securityContextHolderStrategy.createEmptyContext();
        context.setAuthentication(authentication);
        securityContextHolderStrategy.setContext(context);

        chain.doFilter(request, response);
    }

    private static List<GrantedAuthority> toAuthorities(JWTClaimsSet claims) throws ParseException {
        // getStringListClaim gooit een ParseException als de claim geen lijst van strings is.
        List<String> authorizations = claims.getStringListClaim(AUTHORIZATIONS_CLAIM);
        if (authorizations == null) {
            return List.of();
        }
      return authorizations.stream()
                           .map(String::valueOf)
                           .<GrantedAuthority>map(Authority::valueOf)
                           .toList();
    }

    private void reject(HttpServletResponse response, String description) {
        securityContextHolderStrategy.clearContext();
        response.setHeader(
          HttpHeaders.WWW_AUTHENTICATE,
          "Bearer error=\"invalid_token\", error_description=\"" + description + "\""
        );
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
    }
}
