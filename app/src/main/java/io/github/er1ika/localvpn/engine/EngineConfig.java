package io.github.er1ika.localvpn.engine;

import java.net.InetAddress;

public final class EngineConfig {
    public static final int MTU = 1500;
    /** Адрес телефона внутри туннеля и адрес «DNS-сервера», который на самом деле — этот движок. */
    public static final String TUN_ADDRESS = "10.111.222.1";
    public static final String DNS_ADDRESS = "10.111.222.2";

    /** null — автоматический подбор для каждого сайта. */
    public final Desync desync;
    /** Отклонять UDP/443, чтобы приложения перешли с QUIC на TCP, где работает {@link Desync}. */
    public final boolean blockQuic;

    public EngineConfig(Desync desync, boolean blockQuic) {
        this.desync = desync;
        this.blockQuic = blockQuic;
    }

    static int ipToInt(String literal) {
        try {
            return Packets.readInt(InetAddress.getByName(literal).getAddress(), 0);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(literal, e);
        }
    }
}
