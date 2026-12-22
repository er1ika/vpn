package io.github.er1ika.localvpn.engine;

/** Соединение глазами приложения: его адрес и порт, адрес и порт сервера. */
final class FlowKey {
    final int clientIp;
    final int clientPort;
    final int serverIp;
    final int serverPort;

    FlowKey(int clientIp, int clientPort, int serverIp, int serverPort) {
        this.clientIp = clientIp;
        this.clientPort = clientPort;
        this.serverIp = serverIp;
        this.serverPort = serverPort;
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof FlowKey)) return false;
        FlowKey k = (FlowKey) o;
        return clientIp == k.clientIp && clientPort == k.clientPort
                && serverIp == k.serverIp && serverPort == k.serverPort;
    }

    @Override
    public int hashCode() {
        return ((clientIp * 31 + clientPort) * 31 + serverIp) * 31 + serverPort;
    }
}
