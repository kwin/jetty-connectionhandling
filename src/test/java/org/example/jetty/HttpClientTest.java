
package org.example.jetty;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import java.beans.Transient;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.eclipse.jetty.http.HttpVersion;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static java.util.Objects.requireNonNull;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Common set of tests against Http transporter.
 */
@SuppressWarnings({"checkstyle:MethodName"})
@TestMethodOrder(MethodOrderer.MethodName.class)
class HttpClientTest {

    protected static final Path SERVER_STORE_PATH = Paths.get("target/server-store");

    protected static final Path CLIENT_STORE_PATH = Paths.get("target/client-store");

    protected static final Path PEM_QUICHE_SERVER_PATH = Paths.get("target/pems");

    protected static SSLContext defaultSslContext;

    static {
        // uncomment to enable SSL debugging for easier troubleshooting of SSL related test failures
        // System.setProperty("javax.net.debug", "all");
    }

    @BeforeAll
    protected static void beforeAll() throws NoSuchAlgorithmException {
        // populate custom keystore and truststore
        try {
            try (InputStream keyStoreStream =
                            HttpClientTest.class.getClassLoader().getResourceAsStream("ssl/server-store");
                    InputStream trustStoreStream =
                            HttpClientTest.class.getClassLoader().getResourceAsStream("ssl/client-store"); ) {
                Files.copy(keyStoreStream, SERVER_STORE_PATH, StandardCopyOption.REPLACE_EXISTING);
                Files.copy(trustStoreStream, CLIENT_STORE_PATH, StandardCopyOption.REPLACE_EXISTING);
                Files.createDirectories(PEM_QUICHE_SERVER_PATH);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        // override default SSLContext to include our custom keystore and truststore (which are "cross connected" with
        // HttpServer)
        defaultSslContext = SSLContext.getDefault();
        SSLContext.setDefault(createClientSSLContext());
    }

    @AfterAll
    protected static void afterAll() {
        if (defaultSslContext != null) {
            SSLContext.setDefault(defaultSslContext);
        }
    }

    /**
     * Creates an {@link SSLContext} for the client that extends the default keystore and truststore with the entries
     * from {@link #SERVER_STORE_PATH} (password {@code "server-pwd"}) and {@link #CLIENT_STORE_PATH}
     * (password {@code "client-pwd"}).
     *
     * @return an {@link SSLContext} combining default and custom key/trust material
     */
    protected static SSLContext createClientSSLContext() {
        try {
            // Load custom key store (KEY_STORE_PATH acts as truststore in "cross connected" setup)
            KeyStore customTrustStore = KeyStore.getInstance("pkcs12");
            try (InputStream is = Files.newInputStream(SERVER_STORE_PATH)) {
                customTrustStore.load(is, "server-pwd".toCharArray());
            }

            // Load custom trust store (TRUST_STORE_PATH acts as keystore in "cross connected" setup)
            KeyStore customKeyStore = KeyStore.getInstance("pkcs12");
            try (InputStream is = Files.newInputStream(CLIENT_STORE_PATH)) {
                customKeyStore.load(is, "client-pwd".toCharArray());
            }

            // Load default truststore and merge custom entries
            KeyStore defaultTrustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            Path defaultTrustStorePath = Path.of(System.getProperty("java.home"), "lib", "security", "cacerts");
            if (Files.exists(defaultTrustStorePath)) {
                try (InputStream is = Files.newInputStream(defaultTrustStorePath)) {
                    defaultTrustStore.load(is, "changeit".toCharArray());
                }
            } else {
                defaultTrustStore.load(null, null);
            }
            Enumeration<String> aliases = customTrustStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                defaultTrustStore.setCertificateEntry("custom-trust-" + alias, customTrustStore.getCertificate(alias));
            }

            // Load default keystore and merge custom entries
            KeyStore mergedKeyStore = KeyStore.getInstance(KeyStore.getDefaultType());
            mergedKeyStore.load(null, null);
            Enumeration<String> keyAliases = customKeyStore.aliases();
            while (keyAliases.hasMoreElements()) {
                String alias = keyAliases.nextElement();
                if (customKeyStore.isKeyEntry(alias)) {
                    mergedKeyStore.setKeyEntry(
                            alias,
                            customKeyStore.getKey(alias, "client-pwd".toCharArray()),
                            "client-pwd".toCharArray(),
                            customKeyStore.getCertificateChain(alias));
                } else {
                    mergedKeyStore.setCertificateEntry(alias, customKeyStore.getCertificate(alias));
                }
            }

            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(defaultTrustStore);

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(mergedKeyStore, "client-pwd".toCharArray());

            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
            return sslContext;
        } catch (Exception e) {
            throw new RuntimeException("Failed to create SSLContext", e);
        }
    }

    private static final int WAIT_TIME = 5000; // milliseconds to wait for connections to close after client.close()

    @Test
    void testGetHttp1() throws Exception {
        HttpServer httpServer = new HttpServer();
        httpServer.start();
        HttpClient client = new HttpClient(HttpClient.HttpVersion.HTTP_1_1, false);
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        assertEquals(200, client.get(new URI(httpServer.getHttpUrl())));
        client.close();
        // wait a bit for connections to close
        try {
            Thread.sleep(WAIT_TIME); // wait a bit for connections to close
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        httpServer.stop();
    }

    @Test
    void testGetHttp1ViaTLS() throws Exception {
        HttpServer httpServer = new HttpServer();
        httpServer.start();
        httpServer.addHttp2Connector(true);
        HttpClient client = new HttpClient(HttpClient.HttpVersion.HTTP_1_1, true);
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        assertEquals(200, client.get(new URI(httpServer.getHttpsUrl())));
        client.close();
        // wait a bit for connections to close
        try {
            Thread.sleep(WAIT_TIME); // wait a bit for connections to close
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        httpServer.stop();
    }

    @Test
    void testGetHttp2() throws Exception {
        HttpServer httpServer = new HttpServer();
        httpServer.start();
        httpServer.addHttp2Connector(false);
        HttpClient client = new HttpClient(HttpClient.HttpVersion.HTTP_2, true);
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        assertEquals(200, client.get(new URI(httpServer.getHttpsUrl())));
        client.close();
        // wait a bit for connections to close
        try {
            Thread.sleep(WAIT_TIME); // wait a bit for connections to close
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        httpServer.stop();
    }

    @Test
    void testGetHttp3() throws Exception {
        HttpServer httpServer = new HttpServer();
        httpServer.start();
        httpServer.addHttp3Connector(-1);
        HttpClient client = new HttpClient(HttpClient.HttpVersion.HTTP_3, true);
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        assertEquals(200, client.get(new URI(httpServer.getHttp3Url())));
        client.close();
        // wait a bit for connections to close
        try {
            Thread.sleep(WAIT_TIME); // wait a bit for connections to close
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        assertEquals(0, httpServer.getNumConnectedEndPoints());
        httpServer.stop();
    }
}
