import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import static java.nio.charset.StandardCharsets.US_ASCII;

class Peer {
    public static void main(String[] args) throws Exception {
        var reader = new BufferedReader(new InputStreamReader(System.in, US_ASCII));
        var spec = new X509EncodedKeySpec(Base64.getDecoder().decode(reader.readLine()));
        var key = KeyFactory.getInstance("RSA").generatePublic(spec);
        var parts = reader.readLine().split("\\.", -1);
        if (parts.length != 3) throw new IllegalArgumentException("expected compact JWS");
        var signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(key);
        signature.update((parts[0] + "." + parts[1]).getBytes(US_ASCII));
        if (!signature.verify(Base64.getUrlDecoder().decode(parts[2]))) {
            System.exit(3);
        }

        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var pair = generator.generateKeyPair();
        var encoder = Base64.getUrlEncoder().withoutPadding();
        var header = "{\"typ\":\"application/at+jwt\",\"alg\":\"RS256\"}";
        var input = encoder.encodeToString(header.getBytes(US_ASCII)) + "." + parts[1];
        signature.initSign(pair.getPrivate());
        signature.update(input.getBytes(US_ASCII));
        System.out.println(Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
        System.out.println(input + "." + encoder.encodeToString(signature.sign()));
    }
}
