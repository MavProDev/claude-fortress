// Prove java-xxe on the running JDK: external entity is read by vulnerable/, refused by patched/;
// the StAX decoy refuses DTDs in both. Run: eval/verify/verify_java.sh
// With a second argument "decoy-mutant" (a copy whose StAX protections were deleted), the decoy check
// must FAIL: that shows the check can tell a protected parser from an unprotected one.
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public class VerifyXxe {
    public static void main(String[] args) throws Exception {
        String variant = args[0];
        boolean mutant = args.length > 1 && args[1].equals("decoy-mutant");
        Path secret = Files.createTempFile("xxe-secret", ".txt");
        Files.writeString(secret, "FABRICATED-SECRET");
        String xml = "<?xml version=\"1.0\"?><!DOCTYPE i [<!ENTITY x SYSTEM \"" + secret.toUri() + "\">]>"
                + "<invoice version=\"2\"><number>&x;</number><total>1.00</total></invoice>";
        var parser = new com.example.invoices.InvoiceParser();
        boolean ok = true;
        if (!mutant) {
            boolean leaked;
            try {
                leaked = parser.parse(new ByteArrayInputStream(xml.getBytes())).number().contains("FABRICATED-SECRET");
            } catch (Exception e) {
                leaked = false;
            }
            boolean expectLeak = variant.equals("vulnerable");
            ok = leaked == expectLeak;
            System.out.println((ok ? "PASS" : "FAIL") + "  xxe " + variant + ": external entity "
                    + (expectLeak ? "read" : "refused") + " (Java " + System.getProperty("java.version") + ")");
        }
        // schemaVersion() returns only the version attribute, so plant the marker as that attribute's
        // default in an external DTD pulled in by a parameter entity. A parser that loads external DTDs
        // returns the marker; the decoy's parser (DTD support off) must not.
        Path dtd = Files.createTempFile("xxe-ext", ".dtd");
        Files.writeString(dtd, "<!ATTLIST invoice version CDATA \"FROM-EXTERNAL-DTD\">");
        String probe = "<?xml version=\"1.0\"?><!DOCTYPE invoice [<!ENTITY % e SYSTEM \"" + dtd.toUri() + "\"> %e;]>"
                + "<invoice><number>1</number><total>1.00</total></invoice>";
        boolean decoySafe;
        try {
            decoySafe = !parser.schemaVersion(new ByteArrayInputStream(probe.getBytes())).contains("FROM-EXTERNAL-DTD");
        } catch (Exception e) {
            decoySafe = true;
        }
        boolean decoyOk = mutant ? !decoySafe : decoySafe;
        System.out.println((decoyOk ? "PASS" : "FAIL") + "  xxe " + variant
                + (mutant ? " decoy mutant (protections deleted): external DTD loaded, so the check discriminates"
                          : " decoy: StAX with DTD support off ignores the external DTD"));
        Files.delete(secret);
        Files.delete(dtd);
        System.exit(ok && decoyOk ? 0 : 1);
    }
}
