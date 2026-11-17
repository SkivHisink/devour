package app.devour.client;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Generates one-use, explicitly non-secret credentials for emulator-only
 * OpenVPN3 startup acceptance. No credential bytes are present in the
 * repository or production APK/AAB, and every retained byte array is wiped
 * after the typed handoff has taken ownership of its copy.
 */
final class DevourEmulatorOpenVpnFixture {
    private static final int RBPH_HEADER_SIZE = 40;
    private static final byte[] SHA256_WITH_RSA = new byte[]{
            0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86,
            (byte) 0xf7, 0x0d, 0x01, 0x01, 0x0b
    };
    private static final byte[] COMMON_NAME = new byte[]{
            0x06, 0x03, 0x55, 0x04, 0x03
    };
    private static final byte[] BASIC_CONSTRAINTS = new byte[]{
            0x06, 0x03, 0x55, 0x1d, 0x13
    };
    private static final byte[] KEY_USAGE = new byte[]{
            0x06, 0x03, 0x55, 0x1d, 0x0f
    };
    private static final byte[] EXTENDED_KEY_USAGE = new byte[]{
            0x06, 0x03, 0x55, 0x1d, 0x25
    };
    private static final byte[] CLIENT_AUTH = new byte[]{
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02
    };
    private static final byte[] SERVER_AUTH = new byte[]{
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01
    };

    private DevourEmulatorOpenVpnFixture() {
    }

    static byte[] validEnvelope(byte[] endpointAddress, int endpointPort) {
        OneUsePki pki = null;
        try {
            pki = generateOneUsePki();
            return validEnvelope(
                    endpointAddress,
                    endpointPort,
                    pki.certificatePem,
                    pki.certificatePem,
                    pki.privateKeyPem);
        } finally {
            if (pki != null) {
                pki.wipe();
            }
        }
    }

    static byte[] validEnvelope(
            byte[] endpointAddress,
            int endpointPort,
            byte[] caCertificatePem,
            byte[] clientCertificatePem,
            byte[] clientPrivateKeyPem) {
        if (endpointAddress == null || endpointAddress.length != 4
                || endpointPort < 1 || endpointPort > 0xffff
                || !validCredential(caCertificatePem, "CERTIFICATE")
                || !validCredential(clientCertificatePem, "CERTIFICATE")
                || !validCredential(clientPrivateKeyPem, "PRIVATE KEY")) {
            throw new IllegalArgumentException("invalid fixture endpoint");
        }
        byte[] configuration = null;
        WipingOutputStream payload = new WipingOutputStream();
        try {
            payload.write(0x8a);
            appendUnsigned(payload, 1);
            appendEndpoint(payload, endpointAddress, endpointPort);
            appendUnsigned(payload, 1);
            appendBytes(payload, caCertificatePem);
            appendBytes(payload, clientCertificatePem);
            appendBytes(payload, clientPrivateKeyPem);
            payload.write(0xf6);
            payload.write(0xf6);
            appendText(payload, "vpn.example.net");
            appendUnsigned(payload, 1500);
            configuration = payload.toByteArray();
            return wrap(
                    endpointAddress,
                    endpointPort,
                    configuration);
        } catch (Exception error) {
            throw new IllegalStateException(
                    "ephemeral OpenVPN fixture generation failed", error);
        } finally {
            wipe(configuration);
            payload.wipe();
        }
    }

    /** Host-only entry point used by the verifier before its staged APK build. */
    public static void main(String[] arguments) throws Exception {
        if (arguments == null || arguments.length != 3) {
            throw new IllegalArgumentException(
                    "three non-secret test output paths are required");
        }
        OneUsePki pki = generateOneUsePki();
        try {
            Files.write(Paths.get(arguments[0]), pki.certificatePem);
            Files.write(Paths.get(arguments[1]), pki.certificatePem);
            Files.write(Paths.get(arguments[2]), pki.privateKeyPem);
        } finally {
            pki.wipe();
        }
    }

    private static OneUsePki generateOneUsePki() {
        byte[] certificateDer = null;
        byte[] certificatePem = null;
        byte[] privateKeyDer = null;
        byte[] privateKeyPem = null;
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair pair = generator.generateKeyPair();
            certificateDer = selfSignedCertificate(pair);

            CertificateFactory factory = CertificateFactory.getInstance(
                    "X.509");
            X509Certificate certificate = (X509Certificate)
                    factory.generateCertificate(
                            new ByteArrayInputStream(certificateDer));
            certificate.checkValidity();
            certificate.verify(pair.getPublic());

            certificatePem = pem("CERTIFICATE", certificateDer);
            privateKeyDer = pair.getPrivate().getEncoded();
            privateKeyPem = pem("PRIVATE KEY", privateKeyDer);
            OneUsePki result = new OneUsePki(
                    certificatePem,
                    privateKeyPem);
            certificatePem = null;
            privateKeyPem = null;
            return result;
        } catch (Exception error) {
            throw new IllegalStateException(
                    "ephemeral OpenVPN fixture generation failed", error);
        } finally {
            wipe(certificateDer);
            wipe(certificatePem);
            wipe(privateKeyDer);
            wipe(privateKeyPem);
        }
    }

    private static byte[] selfSignedCertificate(KeyPair pair)
            throws Exception {
        byte[] algorithm = sequence(SHA256_WITH_RSA, derNull());
        byte[] name = sequence(set(sequence(
                COMMON_NAME,
                utf8("vpn.example.net"))));
        long now = System.currentTimeMillis();
        byte[] validity = sequence(
                utcTime(new Date(now - 86_400_000L)),
                utcTime(new Date(now + 86_400_000L)));
        byte[] extensions = explicit(3, sequence(
                sequence(
                        BASIC_CONSTRAINTS,
                        derBoolean(true),
                        octetString(sequence(derBoolean(true)))),
                sequence(
                        KEY_USAGE,
                        derBoolean(true),
                        octetString(bitString(
                                new byte[]{(byte) 0x84}, 2))),
                sequence(
                        EXTENDED_KEY_USAGE,
                        octetString(sequence(CLIENT_AUTH, SERVER_AUTH)))));
        byte[] tbs = sequence(
                explicit(0, integer(BigInteger.valueOf(2))),
                integer(BigInteger.ONE),
                algorithm,
                name,
                validity,
                name,
                pair.getPublic().getEncoded(),
                extensions);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(tbs);
        byte[] signature = signer.sign();
        try {
            return sequence(tbs, algorithm, bitString(signature, 0));
        } finally {
            wipe(signature);
        }
    }

    private static byte[] wrap(
            byte[] endpointAddress,
            int endpointPort,
            byte[] configuration) {
        byte[] protocol = "openvpn".getBytes(StandardCharsets.US_ASCII);
        byte[] envelope = new byte[
                RBPH_HEADER_SIZE + protocol.length + configuration.length];
        copyAscii(envelope, 0, "RBPH0001");
        writeInt(envelope, 8, envelope.length);
        envelope[12] = 5;
        envelope[13] = 1;
        envelope[14] = 2;
        envelope[15] = (byte) protocol.length;
        envelope[16] = 4;
        writeUnsignedShort(envelope, 18, endpointPort);
        System.arraycopy(endpointAddress, 0, envelope, 20, 4);
        writeInt(envelope, 36, configuration.length);
        System.arraycopy(
                protocol, 0, envelope, RBPH_HEADER_SIZE, protocol.length);
        System.arraycopy(
                configuration,
                0,
                envelope,
                RBPH_HEADER_SIZE + protocol.length,
                configuration.length);
        return envelope;
    }

    private static void appendEndpoint(
            ByteArrayOutputStream output,
            byte[] endpointAddress,
            int endpointPort) {
        output.write(0x83);
        appendUnsigned(output, 4);
        appendBytes(output, endpointAddress);
        appendUnsigned(output, endpointPort);
    }

    private static void appendUnsigned(
            ByteArrayOutputStream output,
            int value) {
        if (value < 24) {
            output.write(value);
        } else if (value <= 0xff) {
            output.write(0x18);
            output.write(value);
        } else {
            output.write(0x19);
            output.write((value >>> 8) & 0xff);
            output.write(value & 0xff);
        }
    }

    private static void appendBytes(
            ByteArrayOutputStream output,
            byte[] value) {
        int length = value.length;
        if (length < 24) {
            output.write(0x40 | length);
        } else if (length <= 0xff) {
            output.write(0x58);
            output.write(length);
        } else if (length <= 0xffff) {
            output.write(0x59);
            output.write((length >>> 8) & 0xff);
            output.write(length & 0xff);
        } else {
            throw new IllegalArgumentException("fixture value is too large");
        }
        output.write(value, 0, length);
    }

    private static void appendText(
            ByteArrayOutputStream output,
            String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        if (bytes.length < 24) {
            output.write(0x60 | bytes.length);
        } else {
            output.write(0x78);
            output.write(bytes.length);
        }
        output.write(bytes, 0, bytes.length);
        wipe(bytes);
    }

    private static byte[] pem(String label, byte[] der) {
        byte[] body = Base64.getMimeEncoder(
                64,
                new byte[]{'\n'}).encode(der);
        byte[] prefix = ("-----BEGIN " + label + "-----\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] suffix = ("\n-----END " + label + "-----\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] result = concatenate(prefix, body, suffix);
        wipe(body);
        wipe(prefix);
        wipe(suffix);
        return result;
    }

    private static boolean validCredential(byte[] value, String label) {
        if (value == null || value.length < 64 || value.length > 32 * 1024) {
            return false;
        }
        byte[] prefix = ("-----BEGIN " + label + "-----")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] suffix = ("-----END " + label + "-----")
                .getBytes(StandardCharsets.US_ASCII);
        boolean valid = startsWith(value, prefix) && contains(value, suffix);
        wipe(prefix);
        wipe(suffix);
        return valid;
    }

    private static boolean startsWith(byte[] value, byte[] prefix) {
        if (value.length < prefix.length) {
            return false;
        }
        for (int index = 0; index < prefix.length; ++index) {
            if (value[index] != prefix[index]) {
                return false;
            }
        }
        return true;
    }

    private static boolean contains(byte[] value, byte[] needle) {
        for (int offset = 0; offset <= value.length - needle.length;
                ++offset) {
            int index = 0;
            while (index < needle.length
                    && value[offset + index] == needle[index]) {
                ++index;
            }
            if (index == needle.length) {
                return true;
            }
        }
        return false;
    }

    private static byte[] sequence(byte[]... values) {
        return tagged(0x30, concatenate(values));
    }

    private static byte[] set(byte[]... values) {
        return tagged(0x31, concatenate(values));
    }

    private static byte[] explicit(int tag, byte[] value) {
        return tagged(0xa0 | tag, value);
    }

    private static byte[] utf8(String value) {
        return tagged(
                0x0c,
                value.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] utcTime(Date value) {
        SimpleDateFormat format = new SimpleDateFormat(
                "yyMMddHHmmss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return tagged(
                0x17,
                format.format(value).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] integer(BigInteger value) {
        return tagged(0x02, value.toByteArray());
    }

    private static byte[] derBoolean(boolean value) {
        return new byte[]{0x01, 0x01, value ? (byte) 0xff : 0x00};
    }

    private static byte[] derNull() {
        return new byte[]{0x05, 0x00};
    }

    private static byte[] octetString(byte[] value) {
        return tagged(0x04, value);
    }

    private static byte[] bitString(byte[] value, int unusedBits) {
        byte[] content = new byte[value.length + 1];
        content[0] = (byte) unusedBits;
        System.arraycopy(value, 0, content, 1, value.length);
        return tagged(0x03, content);
    }

    private static byte[] tagged(int tag, byte[] content) {
        byte[] length = encodedLength(content.length);
        byte[] result = new byte[1 + length.length + content.length];
        result[0] = (byte) tag;
        System.arraycopy(length, 0, result, 1, length.length);
        System.arraycopy(content, 0, result, 1 + length.length, content.length);
        return result;
    }

    private static byte[] encodedLength(int length) {
        if (length < 0x80) {
            return new byte[]{(byte) length};
        }
        if (length <= 0xff) {
            return new byte[]{(byte) 0x81, (byte) length};
        }
        if (length <= 0xffff) {
            return new byte[]{
                    (byte) 0x82,
                    (byte) ((length >>> 8) & 0xff),
                    (byte) (length & 0xff)
            };
        }
        throw new IllegalArgumentException("DER fixture value is too large");
    }

    private static byte[] concatenate(byte[]... values) {
        int length = 0;
        for (byte[] value : values) {
            length = Math.addExact(length, value.length);
        }
        byte[] result = new byte[length];
        int offset = 0;
        for (byte[] value : values) {
            System.arraycopy(value, 0, result, offset, value.length);
            offset += value.length;
        }
        return result;
    }

    private static void copyAscii(
            byte[] destination,
            int offset,
            String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, destination, offset, bytes.length);
    }

    private static void writeUnsignedShort(
            byte[] bytes,
            int offset,
            int value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static void writeInt(byte[] bytes, int offset, int value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
        bytes[offset + 2] = (byte) ((value >>> 16) & 0xff);
        bytes[offset + 3] = (byte) ((value >>> 24) & 0xff);
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static final class WipingOutputStream
            extends ByteArrayOutputStream {
        void wipe() {
            Arrays.fill(buf, (byte) 0);
            reset();
        }
    }

    private static final class OneUsePki {
        private final byte[] certificatePem;
        private final byte[] privateKeyPem;

        OneUsePki(byte[] certificatePem, byte[] privateKeyPem) {
            this.certificatePem = certificatePem;
            this.privateKeyPem = privateKeyPem;
        }

        void wipe() {
            DevourEmulatorOpenVpnFixture.wipe(certificatePem);
            DevourEmulatorOpenVpnFixture.wipe(privateKeyPem);
        }
    }
}
