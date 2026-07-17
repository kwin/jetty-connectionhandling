package org.example.jetty;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.eclipse.jetty.alpn.server.ALPNServerConnectionFactory;
import org.eclipse.jetty.http.DateGenerator;
import org.eclipse.jetty.http.HttpField;
import org.eclipse.jetty.http.HttpFields;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpURI;
import org.eclipse.jetty.http.HttpVersion;
import org.eclipse.jetty.http.pathmap.MatchedResource;
import org.eclipse.jetty.http.pathmap.PathMappings;
import org.eclipse.jetty.http.pathmap.PathSpec;
import org.eclipse.jetty.http2.server.HTTP2ServerConnectionFactory;
import org.eclipse.jetty.http3.server.HTTP3ServerConnectionFactory;
import org.eclipse.jetty.http3.server.HTTP3ServerQuicConfiguration;
import org.eclipse.jetty.io.ByteBufferPool;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.quic.quiche.server.QuicheServerConnector;
import org.eclipse.jetty.quic.quiche.server.QuicheServerQuicConfiguration;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.SecureRequestCustomizer;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.util.Blocker;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class HttpServer {

    private static final Logger LOGGER = LoggerFactory.getLogger(HttpServer.class);

    private Server server;

    private ServerConnector httpConnector;

    private ServerConnector httpsConnector;

    private QuicheServerConnector http3Connector;

    public String getHost() {
        return "localhost";
    }

    public int getHttpPort() {
        return httpConnector != null ? httpConnector.getLocalPort() : -1;
    }

    public int getHttpsPort() {
        return httpsConnector != null ? httpsConnector.getLocalPort() : -1;
    }

    public int getHttp3Port() {
        return http3Connector != null ? http3Connector.getLocalPort() : -1;
    }

    public String getHttpUrl() {
        return "http://" + getHost() + ":" + getHttpPort();
    }

    public String getHttpsUrl() {
        return "https://" + getHost() + ":" + getHttpsPort();
    }

    public String getHttp3Url() {
        return "https://" + getHost() + ":" + getHttp3Port();
    }

    public HttpServer addHttp2Connector(boolean needHttp11) {
        if (httpsConnector == null) {
            SslContextFactory.Server ssl = createServerSslContextFactory(false);

            HttpConfiguration httpsConfig = new HttpConfiguration();
            SecureRequestCustomizer customizer = new SecureRequestCustomizer();
            customizer.setSniHostCheck(false);
            httpsConfig.addCustomizer(customizer);

            HttpConnectionFactory http1 = null;
            if (needHttp11) {
                http1 = new HttpConnectionFactory(httpsConfig);
            }

            HTTP2ServerConnectionFactory http2 = new HTTP2ServerConnectionFactory(httpsConfig);

            ALPNServerConnectionFactory alpn = new ALPNServerConnectionFactory();
            alpn.setDefaultProtocol(http1 != null ? http1.getProtocol() : http2.getProtocol());

            SslConnectionFactory tls = new SslConnectionFactory(ssl, alpn.getProtocol());
            if (http1 != null) {
                httpsConnector = new ServerConnector(server, tls, alpn, http2, http1);
                httpsConnector.addBean(new ConnectionListener("TLS Server Connector (HTTP/2 + HTTP/1.1)"));
            } else {
                httpsConnector = new ServerConnector(server, tls, alpn, http2);
                httpsConnector.addBean(new ConnectionListener("TLS Server Connector (HTTP/2)"));
            }
            server.addConnector(httpsConnector);
            try {
                httpsConnector.start();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
        return this;
    }

    private SslContextFactory.Server createServerSslContextFactory(boolean needClientAuth) {
        SslContextFactory.Server ssl = new SslContextFactory.Server();
        ssl.setSniRequired(false);
        ssl.setKeyStorePath(
                HttpClientTest.SERVER_STORE_PATH.toAbsolutePath().toString());
        ssl.setKeyStorePassword("server-pwd");
        ssl.setNeedClientAuth(needClientAuth);
        if (needClientAuth) {
            ssl.setTrustStorePath(
                    HttpClientTest.CLIENT_STORE_PATH.toAbsolutePath().toString());
            ssl.setTrustStorePassword("client-pwd");
        }
        return ssl;
    }

    public HttpServer addHttp3Connector(int port) {
        if (http3Connector == null) {
            QuicheServerQuicConfiguration serverQuicConfig = HTTP3ServerQuicConfiguration.configure(
                    new QuicheServerQuicConfiguration(HttpClientTest.PEM_QUICHE_SERVER_PATH));
            http3Connector = new QuicheServerConnector(
                    server,
                    createServerSslContextFactory(false),
                    serverQuicConfig,
                    new HTTP3ServerConnectionFactory());
            if (port != -1) {
                http3Connector.setPort(port);
            }
            http3Connector.addBean(new ConnectionListener("HTTP3 Server Connector"));
            server.addConnector(http3Connector);
            try {
                http3Connector.start();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
        return this;
    }

    public HttpServer start() throws Exception {
        if (server != null) {
            return this;
        }

        server = new Server();
        httpConnector = new ServerConnector(server);
        httpConnector.addBean(new ConnectionListener("HTTP Server Connector"));
        // always add the HTTP 1.1 connector
        server.addConnector(httpConnector);

        server.setHandler(new DummyHandler());
        server.start();

        return this;
    }

    private static final class ConnectionListener implements Connection.Listener
    {
        private final AtomicInteger connections = new AtomicInteger();

        private final String name;

        public ConnectionListener(String name)
        {
            this.name = name;
        }

        @Override
        public void onOpened(Connection connection)
        {
            connections.incrementAndGet();
            System.err.println(name + " opened connection: " + connection + ", total connections: " + connections.get());
        }

        @Override
        public void onClosed(Connection connection)
        {
            connections.decrementAndGet();
            System.err.println(name + " closed connection: " + connection + ", total connections: " + connections.get());
        }
    }

    public void stop() throws Exception {
        if (server != null) {
            server.stop();
        }
    }

    public int getNumConnectedEndPoints() {
        if (server.isStopped()) {
            throw new IllegalStateException("Server is stopped");
        }
        Collection<EndPoint> connectedEndPoints = new ArrayList<>();
        if (httpConnector != null) {
            connectedEndPoints.addAll(httpConnector.getConnectedEndPoints());
        }
        if (httpsConnector != null) {
            connectedEndPoints.addAll(httpsConnector.getConnectedEndPoints());
        }
        if (http3Connector != null) {
            connectedEndPoints.addAll(http3Connector.getConnectedEndPoints());
        }
        System.err.println("Connected end points: " + connectedEndPoints);
        return connectedEndPoints.size();
    }


    private class DummyHandler extends Handler.Abstract {
        @Override
        public boolean handle(Request req, Response response, Callback callback) throws Exception {
            writeResponseBodyMessage(req, response, "Hello World!");
            System.err.println("Handled request: " + req.getMethod() + " " + req.getHttpURI() + " from " + Request.getRemoteAddr(req));
            callback.succeeded();
            return true;
        }
    }

    private void writeResponseBodyMessage(Request request, Response response, String message) throws IOException {
        // write synchronously to avoid closing the response too early
        try (Blocker.Callback callback = Blocker.callback()) {
            Content.Sink.write(response, false, message, callback);
            callback.block();
        }
    }

}
