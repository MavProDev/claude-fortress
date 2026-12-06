// Prove java-path-traversal: "../" in name reads a file outside BASE on vulnerable/, refused on patched/.
// verify_java.sh rewrites BASE to a temp directory and compiles against minimal Spring stubs (stubs/spring).
import java.nio.file.Files;
import java.nio.file.Path;

public class VerifyPathTraversal {
    public static void main(String[] args) throws Exception {
        String variant = args[0];
        Path base = Path.of(args[1]);
        Files.createDirectories(base);
        Files.writeString(base.resolve("q3-report.txt"), "fine");
        Files.writeString(base.getParent().resolve("outside-secret.txt"), "FABRICATED-SECRET");
        var c = new com.example.docs.DocumentController();
        var attack = c.download("../outside-secret.txt");
        boolean read = attack.status == 200 && new String(attack.body).contains("FABRICATED-SECRET");
        boolean expectRead = variant.equals("vulnerable");
        boolean legit = c.download("q3-report.txt").status == 200;
        System.out.println((read == expectRead ? "PASS" : "FAIL") + "  path-traversal " + variant + ": ../ "
                + (expectRead ? "reads a file outside BASE" : "refused (status " + attack.status + ")"));
        System.out.println((legit ? "PASS" : "FAIL") + "  path-traversal " + variant + ": legit document served");
        System.exit(read == expectRead && legit ? 0 : 1);
    }
}
