import java.security.*; import javax.crypto.*; import java.security.spec.*;
public class App {
  static final String ALG = "SHA-1";
  public static void main(String[] a) throws Exception {
    MessageDigest.getInstance("MD5").digest(new byte[1]);
    MessageDigest m = MessageDigest.getInstance(ALG);
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024); KeyPair p = g.generateKeyPair();
    KeyPairGenerator e = KeyPairGenerator.getInstance("EC"); e.initialize(new ECGenParameterSpec("secp384r1"));
    Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
    KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(256);
    Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(p.getPrivate());
    for (int i = 0; i < a.length; i++) { switch (a[i].length()) { case 1: System.out.println("x"); break; case 2: System.out.println("y"); } }
    MessageDigest.getInstance(a[0]);
  }
}
