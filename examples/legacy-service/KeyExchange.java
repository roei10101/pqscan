package example;

import java.security.KeyPairGenerator;
import javax.crypto.KeyAgreement;

/** Demonstration only: classical key agreement that pqscan reports. */
public final class KeyExchange {
    private KeyExchange() {}

    public static KeyAgreement agreement() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        kpg.generateKeyPair();
        return KeyAgreement.getInstance("X25519");
    }
}
