package nl.digid.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.LocatorAdapter;
import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.JwkSet;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.OctetPublicJwk;
import io.jsonwebtoken.security.PublicJwk;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.Key;
import java.security.PublicKey;
import java.security.interfaces.EdECPublicKey;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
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
 * Valideert Ed25519-getekende bearer tokens ({@code "alg":"EdDSA"}, RFC 8037) met jjwt. jjwt
 * verifieert Ed25519 met de JDK zelf (Java 15+), zonder extra crypto-library.
 */
public class JJWTBearerTokenValidationFilter extends OncePerRequestFilter {

    private static final Logger LOG = LoggerFactory.getLogger(JJWTBearerTokenValidationFilter.class);

    private static final String BEARER_PREFIX = "Bearer ";
    private static final String AUTHORIZATIONS_CLAIM = "authorizations";
    private static final String ISSUER = "logius.digid";

    private final JwtParser parser;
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
    public JJWTBearerTokenValidationFilter(String jwksJson) {
        Map<String, PublicKey> keysById = parsePublicKeys(jwksJson);

        // Bepaal de verificatiesleutel per token aan de hand van de "kid"-header, in plaats van één vaste sleutel.
        var keyLocator = new LocatorAdapter<Key>() {
            @Override
            protected Key locate(JwsHeader header) {
                var key = keysById.get(header.getKeyId());
                if (key == null) {
                    throw new JwtException("No key in JWKS for kid '" + header.getKeyId() + "'");
                }
                return key;
            }
        };

        // Alleen EdDSA wordt geaccepteerd; elk ander "alg" (RS256, HS256, ...) wordt afgewezen voordat er
        // een sleutel wordt gezocht. Een token vervalst met "alg":"HS256" en de publieke sleutel als
        // HMAC-secret (algorithm confusion) komt dus nergens. "alg":"none" weigert jjwt standaard al.
        this.parser = Jwts.parser()
          .sig().clear().add(Jwts.SIG.EdDSA).and()
          .keyLocator(keyLocator)
          .requireIssuer(ISSUER)
          .clockSkewSeconds(30)
          .build();
    }

    private static Map<String, PublicKey> parsePublicKeys(String jwksJson) {
        if (jwksJson == null || jwksJson.isBlank()) {
            throw new IllegalArgumentException("JWKS is empty");
        }
        JwkSet jwks;
        try {
            jwks = Jwks.setParser().build().parse(jwksJson);
        } catch (JwtException e) { // MalformedKeySetException e.d.
            throw new IllegalArgumentException("JWKS is not valid JSON / RFC 7517", e);
        }
        if (jwks.getKeys().isEmpty()) {
            throw new IllegalArgumentException("JWKS contains no keys");
        }
        for (Jwk<?> jwk : jwks.getKeys()) {
            if (!(jwk instanceof PublicJwk<?>)) {
                // Vangt ook een private JWK af, oftewel: de private sleutel is in de config gelekt.
                throw new IllegalArgumentException("JWKS entry '" + jwk.getId() + "' is not a public key");
            }
            // Alleen Ed25519 wordt geaccepteerd; een RSA/EC-sleutel (of X25519, Ed448) is een configuratiefout.
            if (!(jwk instanceof OctetPublicJwk<?> okp)
                || !(okp.toKey() instanceof EdECPublicKey edKey)
                || !"Ed25519".equalsIgnoreCase(edKey.getParams().getName())) {
                throw new IllegalArgumentException("JWKS entry '" + jwk.getId() + "' is not an Ed25519 key");
            }
            // De kid moet de RFC 7638-thumbprint van de sleutel zijn. Een afwijkende kid (typefout,
            // handmatig verzonnen, verkeerde sleutel erbij geplakt) laat de app dus niet opstarten.
            var thumbprint = jwk.thumbprint().toString();
            if (!thumbprint.equals(jwk.getId())) {
                throw new IllegalArgumentException(
                  "JWKS entry kid '" + jwk.getId() + "' is not its RFC 7638 thumbprint '" + thumbprint + "'");
            }
        }
        return jwks.getKeys().stream()
          .collect(Collectors.toUnmodifiableMap(Jwk::getId, jwk -> ((PublicJwk<?>) jwk).toKey()));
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

        Claims claims;
        List<GrantedAuthority> authorities;
        try {
            claims = parser.parseSignedClaims(token).getPayload();
            authorities = toAuthorities(claims);
        } catch (ExpiredJwtException e) {
            reject(response, "The access token expired");
            return;
        } catch (JwtException | IllegalArgumentException e) {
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

    private static List<GrantedAuthority> toAuthorities(Claims claims) {
        List<?> authorizations = claims.get(AUTHORIZATIONS_CLAIM, List.class);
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
        // RFC 6750 sectie 3: vertel de client waarom het bearer token is geweigerd.
        response.setHeader(
          HttpHeaders.WWW_AUTHENTICATE,
          "Bearer error=\"invalid_token\", error_description=\"" + description + "\""
        );
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
    }
}
