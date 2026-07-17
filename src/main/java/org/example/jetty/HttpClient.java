package org.example.jetty;

import java.io.Closeable;
import java.net.URI;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLContext;

import org.eclipse.jetty.client.InputStreamResponseListener;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.client.Response;
import org.eclipse.jetty.client.transport.HttpClientConnectionFactory;
import org.eclipse.jetty.client.transport.HttpClientTransportDynamic;
import org.eclipse.jetty.http2.client.HTTP2Client;
import org.eclipse.jetty.http2.client.transport.ClientConnectionFactoryOverHTTP2;
import org.eclipse.jetty.http3.client.HTTP3Client;
import org.eclipse.jetty.http3.client.HTTP3ClientQuicConfiguration;
import org.eclipse.jetty.http3.client.transport.ClientConnectionFactoryOverHTTP3;
import org.eclipse.jetty.io.ClientConnectionFactory;
import org.eclipse.jetty.io.ClientConnector;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.quic.quiche.client.QuicheClientQuicConfiguration;
import org.eclipse.jetty.quic.quiche.client.QuicheTransport;
import org.eclipse.jetty.util.ssl.SslContextFactory;

public final class HttpClient implements Closeable {
 
    private final org.eclipse.jetty.client.HttpClient client;

    enum HttpVersion {
        HTTP_1_1,
        HTTP_2,
        HTTP_3
    }

    HttpClient(HttpVersion httpVersion, boolean insecure) {
        this.client = createClient(httpVersion, insecure);
    }

    protected int get(URI uri) throws Exception {
        Request request = client.newRequest(uri).method("GET");
       
        try (InputStreamResponseListener listener = new InputStreamResponseListener()) {
            request.send(listener);
            Response response = listener.get(5, java.util.concurrent.TimeUnit.SECONDS);
            return response.getStatus();
        }
    }

    @Override
    public void close() {
        try {
            this.client.stop();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private org.eclipse.jetty.client.HttpClient createClient(HttpVersion httpVersion, boolean insecure) throws RuntimeException {
       
        SslContextFactory.Client sslContextFactory = new SslContextFactory.Client();
        if (insecure) {
            // this is also passed on to Quiche for HTTP/3
            sslContextFactory.setEndpointIdentificationAlgorithm(null);
            sslContextFactory.setHostnameVerifier((name, context) -> true);
            sslContextFactory.setTrustAll(true);
        }

        ClientConnector clientConnector = new ClientConnector();
        clientConnector.setSslContextFactory(sslContextFactory);
        Collection<ClientConnectionFactory.Info> connectors = new ArrayList<>();

        switch (httpVersion) {
            case HTTP_3:
                QuicheClientQuicConfiguration clientQuicConfig =
                        HTTP3ClientQuicConfiguration.configure(new QuicheClientQuicConfiguration());
                HTTP3Client http3Client = new HTTP3Client(clientQuicConfig, clientConnector);
                QuicheTransport transport = new QuicheTransport(clientQuicConfig);
                ClientConnectionFactoryOverHTTP3.HTTP3 http3 =
                        new ClientConnectionFactoryOverHTTP3.HTTP3(http3Client, transport);
                connectors.add(http3);
                break; // fallback to HTTP/2 not supported yet (https://github.com/jetty/jetty.project/issues/15423)
            case HTTP_2:
                HTTP2Client http2Client = new HTTP2Client(clientConnector);
                    ClientConnectionFactoryOverHTTP2.HTTP2 http2 =
                            new ClientConnectionFactoryOverHTTP2.HTTP2(http2Client);
                    connectors.add(http2);
                    break;
            case HTTP_1_1:
                connectors.add(HttpClientConnectionFactory.HTTP11); // HTTP/1.1, always supported but has least priority
        }

        HttpClientTransportDynamic dynamicTransport = new HttpClientTransportDynamic(
                clientConnector, connectors.toArray(new ClientConnectionFactory.Info[0]));
        org.eclipse.jetty.client.HttpClient httpClient = new org.eclipse.jetty.client.HttpClient(dynamicTransport);
       // httpClient.setConnectTimeout(connectTimeout);
        //httpClient.setIdleTimeout(requestTimeout);
        
        httpClient.addBean(new ConnectionListener("Jetty HTTP Client Transporter"));
        
        try {
            httpClient.start();
            return httpClient;
        } catch (Exception e) {
            if (e instanceof RuntimeException) {
                throw (RuntimeException) e;
            } else {
                throw new IllegalStateException("Jetty client start failure", e);
            }
        }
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
}
