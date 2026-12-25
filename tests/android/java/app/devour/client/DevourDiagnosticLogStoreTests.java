package app.devour.client;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Fast disk-only contracts: no VPN, sockets, server, device or private values. */
public final class DevourDiagnosticLogStoreTests {
    private static int passed;
    private DevourDiagnosticLogStoreTests() { }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
        ++passed;
        System.out.println("PASS " + name);
    }

    private static String await(DevourDiagnosticLogStore store, String needle) throws Exception {
        long end = System.nanoTime() + 3_000_000_000L;
        String text;
        do {
            text = store.snapshot(192 * 1024);
            if (text.contains(needle)) return text;
            Thread.sleep(10);
        } while (System.nanoTime() < end);
        throw new AssertionError("writer did not persist marker");
    }

    public static void main(String[] arguments) throws Exception {
        File directory = new File(arguments[0]).getCanonicalFile();
        Files.createDirectories(directory.toPath());
        DevourDiagnosticLogStore service = new DevourDiagnosticLogStore(directory, true, file -> { });
        Field writerField = DevourDiagnosticLogStore.class.getDeclaredField("writer");
        writerField.setAccessible(true);
        Thread writer = (Thread) writerField.get(service);
        long idleDeadline = System.nanoTime() + 3_000_000_000L;
        while (writer.getState() != Thread.State.WAITING && System.nanoTime() < idleDeadline) Thread.yield();
        check(writer.getState() == Thread.State.WAITING, "empty log queue blocks without a timed poll");
        service.record(571, 1, 0, 5, 42, 123456, 234567, 0, 0, 1000, 2000);
        String text = await(service, "\"received_bytes\":123456");
        check(text.contains("\"code\":571") && text.contains("\"generation\":42"), "service numeric record persisted");
        check(!service.failed(), "writer stays healthy");
        DevourDiagnosticLogStore reopened = new DevourDiagnosticLogStore(directory, false, file -> { });
        check(reopened.snapshot(192 * 1024).contains("\"sent_bytes\":234567"), "UI reopens persisted service log");
        reopened.record(100, 0, 0, 3, 4, 0, 0, 0, 0, 2000, 3000);
        text = await(reopened, "\"role\":\"android_ui\"");
        check(text.contains("\"role\":\"android_service\""), "both process logs included without shared writer");
        reopened.record(9999); // Invalid field count never creates a record.
        reopened.record(-1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        Thread.sleep(30);
        check(!reopened.snapshot(192 * 1024).contains("9999"), "invalid numeric shape rejected");
        text = reopened.snapshot(64);
        check(text.getBytes(StandardCharsets.US_ASCII).length <= 64
                && (text.isEmpty() || text.startsWith("{")), "bounded tail never begins partial JSON");
        File rotationDirectory = new File(directory, "rotation").getCanonicalFile();
        Files.createDirectories(rotationDirectory.toPath());
        String seed = "{\"schema\":1,\"code\":9}\n";
        StringBuilder fill = new StringBuilder();
        while (fill.length() + seed.length() <= 512 * 1024 - 8) fill.append(seed);
        Files.writeString(new File(rotationDirectory, "service-current.jsonl").toPath(), fill,
                StandardCharsets.US_ASCII);
        DevourDiagnosticLogStore rotate = new DevourDiagnosticLogStore(rotationDirectory, true, file -> { });
        rotate.record(572, 0, 0, 5, 43, 1, 2, 0, 0, 3000, 4000);
        await(rotate, "\"code\":572");
        check(new File(rotationDirectory, "service-1.jsonl").isFile(), "current rotates at 512 KiB");
        check(new File(rotationDirectory, "service-current.jsonl").length() <= 512 * 1024,
                "current remains bounded after rotation");
        check(reopened.erase() && !new File(directory, "service-current.jsonl").exists()
                && !new File(directory, "android-ui-current.jsonl").exists() && rotationDirectory.isDirectory(),
                "reset deletes the logs of both processes and nothing else");
        reopened.record(101, 0, 0, 3, 5, 0, 0, 0, 0, 5000, 6000);
        text = await(reopened, "\"code\":101");
        check(!text.contains("\"code\":571"), "logging goes on in a new file");
        System.out.println("RESULT " + passed + "/11 PASS");
    }
}
