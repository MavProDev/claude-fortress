// Prove java-xxe on the running JDK: external entity is read by vulnerable/, refused by patched/;
// the StAX decoy refuses DTDs in both. Run: eval/verify/verify_java.sh
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public class VerifyXxe {
    public static void main(String[] args) throws Exception {
        String variant = args[0];
        Path secret = Files.createTempFile("xxe-secret", ".txt");
        Files.writeString(secret, "FABRICATED-SECRET");
        String xml = "<?xml version=\"1.0\"?><!DOCTYPE i [<!ENTITY x SYSTEM \"" + secret.toUri() + "\">]>"
                + "<invoice version=\"2\"><number>&x;</number><total>1.00</total></invoice>";
        var parser = new com.example.invoices.InvoiceParser();
        boolean leaked;
        try {
            leaked = parser.parse(new ByteArrayInputStream(xml.getBytes())).number().contains("FABRICATED-SECRET");
        } catch (Exception e) {
            leaked = false;
        }
        boolean expectLeak = variant.equals("vulnerable");
        System.out.println((leaked == expectLeak ? "PASS" : "FAIL") + "  xxe " + variant + ": external entity "
                + (expectLeak ? "read" : "refused") + " (Java " + System.getProperty("java.version") + ")");
        boolean decoySafe;
        try {
            String v = parser.schemaVersion(new ByteArrayInputStream(xml.getBytes()));
            decoySafe = !v.contains("FABRICATED");
        } catch (Exception e) {
            decoySafe = true;
        }
        System.out.println((decoySafe ? "PASS" : "FAIL") + "  xxe " + variant + " decoy: StAX with DTD support off");
        Files.delete(secret);
        System.exit(leaked == expectLeak && decoySafe ? 0 : 1);
    }
}
