// Companion Java 17+ CI gate verifying scope policy exists and bans wildcards.
import java.nio.file.*;

public class ScopePolicyGate {
    public static void main(String[] args) throws Exception {
        Path p = Path.of(args.length > 0 ? args[0] : "../configs/scope_policy.json");
        String content = Files.readString(p);
        if (content.contains("*")) {
            System.err.println("FAIL: Wildcard found in scope policy!");
            System.exit(1);
        }
        System.out.println("PASS: Scope policy " + p + " contains no wildcard targets.");
    }
}
