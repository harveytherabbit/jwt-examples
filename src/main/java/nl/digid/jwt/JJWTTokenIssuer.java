package nl.digid.jwt;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.OctetPublicJwk;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;

/**
 * Uitgevende kant (jjwt). Bevat de <em>private</em> Ed25519-sleutel en is het enige component dat
 * tokens kan aanmaken. In productie zit dit bij de identity provider, niet in de resource server
 * waarop {@link JJWTBearerTokenValidationFilter} draait.
 * <p>
 * De {@code kid} is de JWK Thumbprint (RFC 7638/8037, SHA-256) van de publieke sleutel: een hash
 * over alleen de verplichte velden ({@code crv}, {@code kty}, {@code x}) in vaste volgorde. Dezelfde
 * sleutel levert dus altijd dezelfde {@code kid} op, ongeacht library of machine, en hoeft nergens
 * los geconfigureerd of bijgehouden te worden.
 * <p>
 * Tokens worden ondertekend met EdDSA over Ed25519 (RFC 8037), header {@code "alg":"EdDSA"}. jjwt kent
 * nog geen {@code "alg":"Ed25519"} (RFC 9864); daarom gebruiken beide implementaties {@code EdDSA}.
 */
public class JJWTTokenIssuer {

    private static final String AUTHORIZATIONS_CLAIM = "authorizations";
    private static final String ISSUER = "logius.digid";

    private final PrivateKey privateKey;
    private final OctetPublicJwk<EdECPublicKey> publicJwk;
    private final Duration tokenTtl;

    /**
     * @param keyPair Ed25519-sleutelpaar, bijv. uit {@code KeyPairGenerator.getInstance("Ed25519")}; de publieke helft is nodig om de {@code kid} af te leiden
     */
    public JJWTTokenIssuer(KeyPair keyPair, Duration tokenTtl) {
        if (!(keyPair.getPublic() instanceof EdECPublicKey publicKey)
            || !"Ed25519".equalsIgnoreCase(publicKey.getParams().getName())) {
            // Ed448 is ook een EdEC-sleutel, maar wordt door de validators niet geaccepteerd.
            throw new IllegalArgumentException("EdDSA requires an Ed25519 key pair");
        }
        this.privateKey = keyPair.getPrivate();
        this.publicJwk = Jwks.builder()
          .octetKey(publicKey) // OKP-JWK (RFC 8037): "kty":"OKP", "crv":"Ed25519"
          .algorithm(Jwts.SIG.EdDSA.getId())
          .publicKeyUse("sig")
          .idFromThumbprint() // RFC 7638, standaard SHA-256
          .build();
        this.tokenTtl = tokenTtl;
    }

    /** De RFC 7638-thumbprint van de publieke sleutel, zoals die in de {@code kid}-header komt. */
    public String keyId() {
        return publicJwk.getId();
    }

    /**
     * JWKS-document met alleen de publieke sleutel: precies wat in de ConfigMap van de validators
     * hoort. Bevat nooit private sleutelvelden.
     */
    public String publicJwks() {
        return "{\"keys\":[" + Jwks.json(publicJwk) + "]}";
    }

    public String generateToken(String userId, Collection<Authority> roles) {
        var now = Instant.now();
        return Jwts.builder()
          // Deterministische kid (RFC 7638): de validator vindt hiermee de bijbehorende publieke sleutel
          .header().keyId(publicJwk.getId()).and()
          .issuer(ISSUER)
          .subject(userId)
          .claim(AUTHORIZATIONS_CLAIM, roles.stream().map(Authority::toString).toList())
          .issuedAt(Date.from(now))
          .expiration(Date.from(now.plus(tokenTtl)))
          .signWith(privateKey, Jwts.SIG.EdDSA)
          .compact();
    }
}
