package nl.digid.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;

/**
 * Uitgevende kant (Nimbus). Bevat de <em>private</em> Ed25519-sleutel en is het enige component dat
 * tokens kan aanmaken. In productie zit dit bij de identity provider, niet in de resource server
 * waarop {@link NimbusBearerTokenValidationFilter} draait.
 * <p>
 * De {@code kid} is de JWK Thumbprint (RFC 7638/8037, SHA-256) van de publieke sleutel: een hash
 * over alleen de verplichte velden ({@code crv}, {@code kty}, {@code x}) in vaste volgorde. Dezelfde
 * sleutel levert dus altijd dezelfde {@code kid} op, ongeacht library of machine, en hoeft nergens
 * los geconfigureerd of bijgehouden te worden.
 * <p>
 * Tokens worden ondertekend met EdDSA over Ed25519 (RFC 8037), header {@code "alg":"EdDSA"}. Nimbus
 * kent ook {@code "alg":"Ed25519"} (RFC 9864), maar jjwt nog niet; met {@code EdDSA} zijn de tokens
 * van beide issuers door beide validators te controleren.
 */
public class NimbusTokenIssuer {

    private static final String AUTHORIZATIONS_CLAIM = "authorizations";
    private static final String ISSUER = "logius.digid";
    private static final int ED25519_KEY_LENGTH = 32;

    private final Ed25519Signer signer;
    private final OctetKeyPair publicJwk;
    private final JWSHeader header;
    private final Duration tokenTtl;

    /**
     * @param keyPair Ed25519-sleutelpaar, bijv. uit {@code KeyPairGenerator.getInstance("Ed25519")};
     *                de publieke helft is nodig om de {@code kid} af te leiden
     */
    public NimbusTokenIssuer(KeyPair keyPair, Duration tokenTtl) {
        if (!(keyPair.getPublic() instanceof EdECPublicKey publicKey)
            || !(keyPair.getPrivate() instanceof EdECPrivateKey privateKey)
            || !"Ed25519".equalsIgnoreCase(publicKey.getParams().getName())) {
            // Ed448 is ook een EdEC-sleutel, maar wordt door de validators niet geaccepteerd.
            throw new IllegalArgumentException("EdDSA requires an Ed25519 key pair");
        }
        // Nimbus werkt met JWK's in plaats van JCA-sleutels: zet het JDK-sleutelpaar om naar een OKP-JWK.
        var x = Base64URL.encode(encodePublicKey(publicKey));
        var d = Base64URL.encode(privateKey.getBytes()
          .orElseThrow(() -> new IllegalArgumentException("Ed25519 private key is not extractable")));
        try {
            var privateJwk = new OctetKeyPair.Builder(Curve.Ed25519, x)
              .d(d)
              .algorithm(JWSAlgorithm.EdDSA)
              .keyUse(KeyUse.SIGNATURE)
              .keyIDFromThumbprint() // RFC 7638, standaard SHA-256
              .build();
            // Ed25519Signer (via Tink) is thread-safe en controleert dat de sleutel bij Curve.Ed25519 hoort.
            this.signer = new Ed25519Signer(privateJwk);
            this.publicJwk = privateJwk.toPublicJWK();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to set up Ed25519 signer", e);
        }
        // Deterministische kid (RFC 7638): de validator vindt hiermee de bijbehorende publieke sleutel
        this.header = new JWSHeader.Builder(JWSAlgorithm.EdDSA).keyID(publicJwk.getKeyID()).build();
        this.tokenTtl = tokenTtl;
    }

    /**
     * Codeert een Ed25519-punt zoals RFC 8032 sectie 5.1.2 voorschrijft: de y-coördinaat als 32 bytes
     * little-endian, met in het hoogste bit van de laatste byte of x oneven is. Dat is de {@code x}
     * van een OKP-JWK (RFC 8037).
     */
    private static byte[] encodePublicKey(EdECPublicKey publicKey) {
        var point = publicKey.getPoint();
        byte[] bigEndian = point.getY().toByteArray();
        if (point.getY().signum() < 0 || point.getY().bitLength() > 255) {
            throw new IllegalArgumentException("Invalid Ed25519 public key");
        }
        var encoded = new byte[ED25519_KEY_LENGTH];
        // toByteArray() is big-endian en kan een voorloopnul voor het tekenbit hebben: omkeren en inkorten.
        for (int i = 0; i < ED25519_KEY_LENGTH && i < bigEndian.length; i++) {
            encoded[i] = bigEndian[bigEndian.length - 1 - i];
        }
        if (point.isXOdd()) {
            encoded[ED25519_KEY_LENGTH - 1] |= (byte) 0x80;
        }
        return encoded;
    }

    /** De RFC 7638-thumbprint van de publieke sleutel, zoals die in de {@code kid}-header komt. */
    public String keyId() {
        return publicJwk.getKeyID();
    }

    /**
     * JWKS-document met alleen de publieke sleutel: precies wat in de ConfigMap van de validators
     * hoort. Bevat nooit private sleutelvelden ({@code publicJwk} heeft er geen).
     */
    public String publicJwks() {
        return new JWKSet(publicJwk).toString();
    }

    public String generateToken(String userId, Collection<Authority> roles) {
        var now = Instant.now();
        var claims = new JWTClaimsSet.Builder()
          .issuer(ISSUER)
          .subject(userId)
          .claim(AUTHORIZATIONS_CLAIM, roles.stream().map(Authority::toString).toList())
          .issueTime(Date.from(now))
          .expirationTime(Date.from(now.plus(tokenTtl)))
          .build();

        var jwt = new SignedJWT(header, claims);
        try {
            jwt.sign(signer);
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT", e);
        }
        return jwt.serialize();
    }
}
