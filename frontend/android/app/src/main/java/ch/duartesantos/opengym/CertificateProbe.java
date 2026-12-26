package ch.duartesantos.opengym;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509KeyManager;

/** Read CertificateRequest hints without sending HTTP, a client identity or pairing data. */
final class CertificateProbe implements X509KeyManager {
    boolean requested;
    String[] keyTypes;
    Principal[] issuers;

    static CertificateProbe inspect(URL url) {
        ServerIdentity.origin(url);
        CertificateProbe probe = new CertificateProbe();
        int port = url.getPort() < 0 ? 443 : url.getPort();
        try (Socket socket = new Socket()) {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(new KeyManager[]{probe}, null, null);
            socket.connect(new InetSocketAddress(url.getHost(), port), 3000);
            try (SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(socket, url.getHost(), port, true)) {
                tls.setSoTimeout(3000);
                tls.setSSLParameters(ServerIdentity.clientParameters(tls.getSSLParameters()));
                tls.startHandshake();
            }
        } catch (IOException | GeneralSecurityException ignored) {
            // A mandatory mTLS handshake can fail after chooseClientAlias returns null.
            // Offline selection still works without hints.
        }
        return probe;
    }

    @Override public String chooseClientAlias(String[] types, Principal[] accepted, Socket socket) {
        requested = true;
        keyTypes = types == null || types.length == 0 ? null : types.clone();
        issuers = accepted == null || accepted.length == 0 ? null : accepted.clone();
        return null;
    }

    @Override public String[] getClientAliases(String type, Principal[] issuers) { return null; }
    @Override public PrivateKey getPrivateKey(String alias) { return null; }
    @Override public X509Certificate[] getCertificateChain(String alias) { return null; }
    @Override public String[] getServerAliases(String type, Principal[] issuers) { return null; }
    @Override public String chooseServerAlias(String type, Principal[] issuers, Socket socket) { return null; }
}
